import csv
import io
import re

from django import forms
from django.contrib import admin, messages
from django.contrib.auth.models import User
from django.core.exceptions import PermissionDenied
from django.db import IntegrityError, transaction
from django.db.models import Count
from django.http import HttpResponseRedirect
from django.template.response import TemplateResponse
from django.urls import path, reverse

from .analyzer import (
    find_rule_duplicates,
    import_rules_from_lines,
    invalidate_rule_buckets_cache,
    reparse_rules,
)
from .frst_extractors import path_key
from .rule_sets import invalidate_for_rule_owner, set_forced_private
from .tagging import auto_tag_rules
from .upload_utils import start_reanalysis_process, start_rebuild_rows_process
from .forum_names import name_key, name_q
from .username_merge import clean_forum_username, rename_forum_usernames, same_user_groups


def _invalidate_for_owner_ids(owner_ids):
    """Invalidate caches for each unique owner referenced in `owner_ids`."""
    if not owner_ids:
        return
    for owner in User.objects.filter(pk__in=owner_ids).select_related('fenris_profile'):
        invalidate_for_rule_owner(owner)
from .models import (
    Fact,
    FactRule,
    FactTagSource,
    RuleCondition,
    AccessLog,
    ApiRequestLog,
    ApiToken,
    CentralboxAutoQueue,
    CentralboxFreshLookup,
    ClassificationRule,
    Fixlist,
    FixlistSnippet,
    HashVerdict,
    InfectionCase,
    InfectionCaseFixlist,
    InfectionCaseLog,
    InfectionCaseNote,
    LogTypeDetectionRule,
    ParsedFilepathExclusion,
    SiteConfig,
    SpamFilterHit,
    SpamFilterRule,
    Speech,
    UploadedLog,
    UploadedLogAnalysis,
    UserProfile,
)


def _listed_exclusions(exclude_pk=None) -> dict:
    """{path key: ParsedFilepathExclusion} of the list. Keyed by path_key, not
    by the stored text: a row saved under an older normalization counts too."""
    return {path_key(row.normalized_filepath): row
            for row in ParsedFilepathExclusion.objects.exclude(pk=exclude_pk)}


class PathExclusionForm(forms.ModelForm):
    """One exclusion; a path that is in the list already is refused by name."""

    def clean_normalized_filepath(self):
        key = path_key(self.cleaned_data['normalized_filepath'])
        listed = _listed_exclusions(self.instance.pk).get(key)
        if listed is not None:
            state = '' if listed.is_enabled else ' (disabled)'
            raise forms.ValidationError(f'Already in the list{state}: {listed.normalized_filepath}')
        return key


class PathExclusionsAddForm(forms.Form):
    paths = forms.CharField(
        widget=forms.Textarea(attrs={'rows': 18, 'cols': 100}),
        help_text='One full file path per line. Case does not matter, and the user name in a path is ignored.',
    )
    note = forms.CharField(required=False, max_length=500, help_text='Saved with every path added.')

    def clean_paths(self):
        """The paths in the form the list stores them, each once."""
        keys = {}
        invalid = []
        for line in self.cleaned_data['paths'].splitlines():
            text = line.strip().strip('"').strip()
            if not text:
                continue
            key = path_key(text)
            if re.match(r'(?:[a-z]:\\|\\\\|%[^%]+%\\).', key):
                keys[key] = None
            else:
                invalid.append(text[:200])
        if invalid:
            raise forms.ValidationError(
                [f'Not a full file path: {text}' for text in invalid[:20]]
            )
        return list(keys)


class RuleImportForm(forms.Form):
    status = forms.ChoiceField(
        choices=[
            choice
            for choice in ClassificationRule.STATUS_CHOICES
            if choice[0] != ClassificationRule.STATUS_UNKNOWN
        ],
        help_text='Select the target state for all imported lines.',
    )
    source_name = forms.CharField(
        required=False,
        max_length=128,
        help_text='Optional source label, for example badlist.txt',
    )
    rules_text = forms.CharField(
        required=False,
        widget=forms.Textarea(attrs={'rows': 16, 'cols': 120}),
        help_text='Paste one rule per line in Fenris format.',
    )
    rules_file = forms.FileField(
        required=False,
        help_text='Or upload a text file in Fenris format.',
    )

    def clean(self):
        cleaned = super().clean()
        rules_text = cleaned.get('rules_text', '')
        rules_file = cleaned.get('rules_file')
        if not rules_text and not rules_file:
            raise forms.ValidationError('Provide pasted rule text or upload a file.')
        return cleaned


class MalextBulkUploadForm(forms.Form):
    csv_file = forms.FileField(
        help_text=(
            'CSV export from malext.io '
            '(columns extension_id, name, reason).'
        ),
    )


EXT_ID_RE = re.compile(r'^[a-p]{32}$')
EXT_ID_TOKEN_RE = re.compile(r'[a-p]{32}')
MALEXT_SOURCE_NAME = 'malext.io'
MALEXT_MALWARE_REASON = 'malware'
MALEXT_NAME_SKIP = {'unknown'}
MALEXT_CURLY_QUOTES = '“”‘’"\''


def _normalize_malext_name(raw):
    if not raw:
        return ''
    cleaned = raw.strip().strip(MALEXT_CURLY_QUOTES).strip()
    if cleaned.lower() in MALEXT_NAME_SKIP:
        return ''
    return cleaned


def _build_malext_description(name, reason):
    parts = [f'from {MALEXT_SOURCE_NAME}']
    if name:
        parts.append(name)
    if reason:
        parts.append(reason)
    return ', '.join(parts)


def _status_for_malext_reason(reason):
    if (reason or '').strip().lower() == MALEXT_MALWARE_REASON:
        return ClassificationRule.STATUS_MALWARE
    return ClassificationRule.STATUS_PUP


class ChangeRuleOwnerForm(forms.Form):
    new_owner = forms.ModelChoiceField(
        queryset=User.objects.order_by('username'),
        label='New owner',
    )
    limit_to_last_n = forms.IntegerField(
        required=False,
        min_value=1,
        label='Limit to last N (optional)',
        help_text='If set, restricts the reassignment to the most recently created N rules from the selection.',
    )


def _admin_page_context(model_admin, request, title) -> dict:
    """The context every custom admin page of `model_admin` starts from."""
    return {
        **model_admin.admin_site.each_context(request),
        'opts': model_admin.model._meta,
        'title': title,
    }


class ReadOnlyAdminMixin:
    """Admin for rows only the app writes: they can be viewed and deleted, never added or edited."""

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False


@admin.register(Fixlist)
class FixlistAdmin(admin.ModelAdmin):
    list_display = ('username', 'owner', 'download_count', 'is_protected', 'created_at', 'share_token')
    list_filter = ('created_at', 'is_public', 'is_protected')
    search_fields = ('username', 'owner__username')
    readonly_fields = ('download_count', 'share_token', 'created_at', 'updated_at')
    fields = ('owner', 'username', 'content', 'internal_note', 'download_count', 'share_token', 'created_at', 'updated_at', 'is_public')


@admin.register(AccessLog)
class AccessLogAdmin(admin.ModelAdmin):
    list_display = ('fixlist', 'accessed_at', 'ip_address')
    list_filter = ('accessed_at',)
    readonly_fields = ('accessed_at', 'ip_address')


@admin.register(ApiToken)
class ApiTokenAdmin(ReadOnlyAdminMixin, admin.ModelAdmin):
    """Read-only: tokens are issued on the api tokens page, where the raw value is shown once."""

    list_display = ('prefix', 'user', 'name', 'created_at', 'expires_at', 'last_used_at', 'revoked_at', 'revoked_by')
    list_filter = ('revoked_at', 'expires_at')
    search_fields = ('user__username', 'name', 'prefix')
    readonly_fields = list_display
    fields = list_display
    actions = ['revoke_tokens']

    @admin.action(description='Revoke selected tokens')
    def revoke_tokens(self, request, queryset):
        revoked = sum(int(token.revoke(by=request.user)) for token in queryset)
        self.message_user(request, f'Revoked {revoked} token(s).', messages.SUCCESS)


@admin.register(ApiRequestLog)
class ApiRequestLogAdmin(ReadOnlyAdminMixin, admin.ModelAdmin):
    list_display = ('created_at', 'user', 'endpoint', 'target', 'status_code', 'count', 'response_bytes', 'duration_ms', 'ip_address')
    list_filter = ('endpoint', 'status_code', 'created_at')
    search_fields = ('user__username', 'target', 'ip_address')
    readonly_fields = (
        'created_at', 'token', 'user', 'endpoint', 'target', 'status_code', 'count',
        'response_bytes', 'duration_ms', 'ip_address', 'user_agent',
    )


@admin.register(HashVerdict)
class HashVerdictAdmin(ReadOnlyAdminMixin, admin.ModelAdmin):
    """centralbox answers cached per SHA256; written only by fixlist/centralbox.py.
    Deleting a row makes the hash be looked up again."""

    list_display = ('sha256', 'state', 'verdict', 'family', 'malware_type', 'threat_score', 'checked_at', 'next_check_at')
    list_filter = ('state', 'verdict')
    search_fields = ('sha256', 'family')
    readonly_fields = (
        'sha256', 'state', 'verdict', 'family', 'malware_type', 'score', 'threat_score',
        'provider_counts', 'links', 'checked_at', 'next_check_at',
    )


@admin.register(CentralboxFreshLookup)
class CentralboxFreshLookupAdmin(ReadOnlyAdminMixin, admin.ModelAdmin):
    """Fresh centralbox lookups helpers started; a row blocks new lookups of
    the hash until the cooldown ends. Deleting a row lifts the cooldown."""

    list_display = ('sha256', 'state', 'auto', 'requested_by', 'requested_at', 'finished_at')
    list_filter = ('state', 'auto')
    search_fields = ('sha256', 'requested_by__username')
    readonly_fields = ('sha256', 'state', 'auto', 'requested_by', 'requested_at', 'finished_at')


@admin.register(CentralboxAutoQueue)
class CentralboxAutoQueueAdmin(ReadOnlyAdminMixin, admin.ModelAdmin):
    """Likely malicious hashes waiting for an automatic fresh centralbox
    lookup (centralbox_auto.py), next first. Deleting a row skips the hash."""

    list_display = ('hash', 'priority', 'reason', 'enqueued_at')
    list_filter = ('priority',)
    search_fields = ('hash', 'reason')
    readonly_fields = ('hash', 'priority', 'reason', 'enqueued_at')


class RuleConditionInline(admin.TabularInline):
    """A rule's conditions on facts and tags, read-only: they are edited in the
    rule editor, which keeps ClassificationRule.condition_key in step with them."""
    model = RuleCondition
    extra = 0
    can_delete = False
    fields = ('fact', 'tag', 'polarity', 'scope')
    readonly_fields = fields

    def has_add_permission(self, request, obj=None):
        return False


class FactTagSourceInline(admin.TabularInline):
    model = FactTagSource
    extra = 0
    fields = ('tag', 'statuses', 'mode', 'include_filepath_fallback')


@admin.register(Fact)
class FactAdmin(admin.ModelAdmin):
    list_display = ('name', 'updated_by', 'updated_at')
    search_fields = ('name', 'description')
    readonly_fields = ('created_by', 'updated_by', 'created_at', 'updated_at')
    inlines = [FactTagSourceInline]

    def save_model(self, request, obj, form, change):
        super().save_model(request, obj, form, change)
        invalidate_rule_buckets_cache(None)

    def save_related(self, request, form, formsets, change):
        super().save_related(request, form, formsets, change)
        invalidate_rule_buckets_cache(None)

    def delete_model(self, request, obj):
        super().delete_model(request, obj)
        invalidate_rule_buckets_cache(None)

    def delete_queryset(self, request, queryset):
        super().delete_queryset(request, queryset)
        invalidate_rule_buckets_cache(None)


@admin.register(FactRule)
class FactRuleAdmin(admin.ModelAdmin):
    list_display = ('fact', 'owner', 'match_type', 'source_text', 'whole_log', 'is_enabled', 'updated_at')
    list_filter = ('match_type', 'whole_log', 'is_enabled', 'owner')
    search_fields = ('source_text', 'description', 'fact__name', 'owner__username')
    readonly_fields = ('created_at', 'updated_at')

    # Fact rules feed the analyzer's rule buckets: drop them on every change.
    def save_model(self, request, obj, form, change):
        super().save_model(request, obj, form, change)
        invalidate_rule_buckets_cache(None)

    def delete_model(self, request, obj):
        super().delete_model(request, obj)
        invalidate_rule_buckets_cache(None)

    def delete_queryset(self, request, queryset):
        super().delete_queryset(request, queryset)
        invalidate_rule_buckets_cache(None)


@admin.register(ClassificationRule)
class ClassificationRuleAdmin(admin.ModelAdmin):
    change_list_template = 'admin/fixlist/classificationrule/change_list.html'
    inlines = [RuleConditionInline]
    list_display = ('status', 'owner', 'match_type', 'entry_type', 'short_source', 'company', 'source_name', 'is_enabled', 'updated_at')
    list_filter = ('status', 'owner', 'match_type', 'entry_type', 'is_enabled', 'source_name')
    search_fields = ('source_text', 'description', 'name', 'filepath', 'clsid', 'company', 'owner__username')
    readonly_fields = ('created_at', 'updated_at')
    actions = ['change_owner', 'strip_leading_case_insensitive_flag', 'reparse_from_source_text']

    fieldsets = (
        (
            None,
            {
                'fields': (
                    'status',
                    'owner',
                    'match_type',
                    'priority',
                    'source_text',
                    'description',
                    'source_name',
                    'is_enabled',
                    'color_whole_line',
                    'color_match',
                    'match_unit',
                    'only_entry_types',
                )
            },
        ),
        (
            'Log types',
            {
                'description': 'Leave "all log types" off to apply the rule only to the listed log type names.',
                'fields': ('all_log_types', 'log_types'),
            },
        ),
        (
            'Parsed Metadata',
            {
                'fields': (
                    'entry_type',
                    'clsid',
                    'name',
                    'filepath',
                    'normalized_filepath',
                    'filename',
                    'company',
                    'arguments',
                    'file_not_signed',
                    'attributes',
                    'is_hidden',
                ),
            },
        ),
        ('Timestamps', {'fields': ('created_at', 'updated_at')}),
    )

    # Every worker keeps the rule buckets until the rules version moves (the
    # analyzer and the rule editor's previews read them): bump it on each change
    # here, as the rule editor does. All rule sets, as the owner may change.
    def save_model(self, request, obj, form, change):
        super().save_model(request, obj, form, change)
        invalidate_rule_buckets_cache(None)

    def save_related(self, request, form, formsets, change):
        super().save_related(request, form, formsets, change)
        invalidate_rule_buckets_cache(None)

    def delete_model(self, request, obj):
        super().delete_model(request, obj)
        invalidate_rule_buckets_cache(None)

    def delete_queryset(self, request, queryset):
        super().delete_queryset(request, queryset)
        invalidate_rule_buckets_cache(None)

    def short_source(self, obj):
        if len(obj.source_text) <= 80:
            return obj.source_text
        return obj.source_text[:77] + '...'

    short_source.short_description = 'source_text'

    @admin.action(description='Re-parse selected rules from source_text')
    def reparse_from_source_text(self, request, queryset):
        result = reparse_rules(queryset, apply=True)
        scanned = queryset.count()
        if result["changed"]:
            level = messages.SUCCESS
            preview = '; '.join(
                f"#{diff['rule'].id} ({', '.join(diff['fields'].keys())})"
                for diff in result["diffs"][:5]
            )
            suffix = '' if len(result["diffs"]) <= 5 else ' (…)'
            message = (
                f"Re-parsed {result['changed']} of {scanned} rule(s). "
                f"Unchanged: {result['unchanged']}. Unparseable: {result['unparseable']}. "
                f"Updated: {preview}{suffix}"
            )
        else:
            level = (
                messages.WARNING if result["unparseable"] else messages.INFO
            )
            message = (
                f"Scanned {scanned} rule(s). No parsed metadata differed from "
                f"the current parser. Unparseable: {result['unparseable']}."
            )
        self.message_user(request, message, level=level)

    @admin.action(description='Strip leading "(?i)" from selected regex rules')
    def strip_leading_case_insensitive_flag(self, request, queryset):
        prefix = '(?i)'
        regex_qs = queryset.filter(match_type=ClassificationRule.MATCH_REGEX)
        skipped_non_regex = queryset.count() - regex_qs.count()

        candidates = regex_qs.filter(source_text__startswith=prefix)
        skipped_no_prefix = regex_qs.count() - candidates.count()

        updated = 0
        skipped_conflicts = []
        skipped_empty = 0
        touched_owner_ids = set()

        for rule in candidates.iterator():
            new_source = rule.source_text[len(prefix):]
            if not new_source:
                skipped_empty += 1
                continue
            try:
                with transaction.atomic():
                    rule.source_text = new_source
                    rule.save(update_fields=['source_text', 'updated_at'])
                updated += 1
                if rule.owner_id is not None:
                    touched_owner_ids.add(rule.owner_id)
            except IntegrityError:
                skipped_conflicts.append(rule)

        if updated:
            _invalidate_for_owner_ids(touched_owner_ids)

        parts = [f'Stripped "(?i)" prefix from {updated} regex rule(s).']
        if skipped_non_regex:
            parts.append(f'Skipped {skipped_non_regex} non-regex rule(s).')
        if skipped_no_prefix:
            parts.append(f'Skipped {skipped_no_prefix} regex rule(s) without "(?i)" prefix.')
        if skipped_empty:
            parts.append(f'Skipped {skipped_empty} where stripping would leave an empty pattern.')
        if skipped_conflicts:
            examples = '; '.join(
                f'#{r.pk} {r.source_text[:60]}'
                for r in skipped_conflicts[:5]
            )
            suffix = '' if len(skipped_conflicts) <= 5 else ' (…)'
            parts.append(
                f'Skipped {len(skipped_conflicts)} due to '
                f'collision with an existing rule: {examples}{suffix}'
            )
        level = (
            messages.WARNING
            if (skipped_conflicts or skipped_empty or skipped_non_regex)
            else messages.SUCCESS
        )
        self.message_user(request, ' '.join(parts), level=level)

    @admin.action(description='Change owner of selected rules…')
    def change_owner(self, request, queryset):
        if request.POST.get('apply'):
            form = ChangeRuleOwnerForm(request.POST)
            if form.is_valid():
                new_owner = form.cleaned_data['new_owner']
                limit_n = form.cleaned_data.get('limit_to_last_n')
                if limit_n:
                    target_pks = list(
                        queryset.order_by('-created_at').values_list('pk', flat=True)[:limit_n]
                    )
                else:
                    target_pks = list(queryset.values_list('pk', flat=True))

                target_qs = ClassificationRule.objects.filter(pk__in=target_pks)

                try:
                    with transaction.atomic():
                        updated = target_qs.exclude(owner=new_owner).update(owner=new_owner)
                    skipped_conflicts = []
                    already_owned = target_qs.filter(owner=new_owner).count()
                except IntegrityError:
                    updated = 0
                    already_owned = 0
                    skipped_conflicts = []
                    for rule in target_qs.iterator():
                        if rule.owner_id == new_owner.id:
                            already_owned += 1
                            continue
                        try:
                            with transaction.atomic():
                                ClassificationRule.objects.filter(pk=rule.pk).update(
                                    owner=new_owner,
                                )
                            updated += 1
                        except IntegrityError:
                            skipped_conflicts.append(rule)

                parts = [f'Reassigned {updated} rule(s) to {new_owner.username}.']
                if already_owned:
                    parts.append(
                        f'Skipped {already_owned} already owned by {new_owner.username}.'
                    )
                if skipped_conflicts:
                    examples = '; '.join(
                        f'#{r.pk} [{r.match_type}] {r.source_text[:60]}'
                        for r in skipped_conflicts[:5]
                    )
                    suffix = '' if len(skipped_conflicts) <= 5 else ' (…)'
                    parts.append(
                        f'Skipped {len(skipped_conflicts)} due to existing '
                        f'(status, match_type, source_text) collisions under '
                        f'{new_owner.username}: {examples}{suffix}'
                    )
                level = messages.WARNING if skipped_conflicts else messages.SUCCESS
                self.message_user(request, ' '.join(parts), level=level)
                return None
        else:
            form = ChangeRuleOwnerForm()

        context = {
            **_admin_page_context(self, request, 'Change owner of selected rules'),
            'form': form,
            'rule_count': queryset.count(),
            'selected_ids': list(queryset.values_list('pk', flat=True)),
            'action_name': 'change_owner',
        }
        return TemplateResponse(
            request,
            'admin/fixlist/classificationrule/change_owner.html',
            context,
        )

    def get_urls(self):
        urls = super().get_urls()
        custom_urls = [
            path(
                'import-rules/',
                self.admin_site.admin_view(self.import_rules_view),
                name='fixlist_classificationrule_import_rules',
            ),
            path(
                'import-malext-extensions/',
                self.admin_site.admin_view(self.import_malext_extensions_view),
                name='fixlist_classificationrule_import_malext_extensions',
            ),
            path(
                'reparse-all/',
                self.admin_site.admin_view(self.reparse_all_view),
                name='fixlist_classificationrule_reparse_all',
            ),
            path(
                'duplicates/',
                self.admin_site.admin_view(self.duplicates_view),
                name='fixlist_classificationrule_duplicates',
            ),
            path(
                'bad-regex/',
                self.admin_site.admin_view(self.bad_regex_view),
                name='fixlist_classificationrule_bad_regex',
            ),
        ]
        return custom_urls + urls

    def reparse_all_view(self, request):
        qs = ClassificationRule.objects.reparseable()
        scanned = qs.count()

        if request.method == 'POST':
            result = reparse_rules(qs, apply=True)
            self.message_user(
                request,
                (
                    f"Re-parsed {result['changed']} of {scanned} rule(s). "
                    f"Unchanged: {result['unchanged']}. "
                    f"Skipped (match_type would change): {result['match_type_skip']}. "
                    f"Unparseable: {result['unparseable']}."
                ),
                level=messages.SUCCESS if result['changed'] else messages.INFO,
            )
            return HttpResponseRedirect(
                reverse('admin:fixlist_classificationrule_changelist')
            )

        from django.core.paginator import Paginator

        preview = reparse_rules(qs, apply=False)
        per_page = 50
        paginator = Paginator(preview['diffs'], per_page)
        page_number = request.GET.get('page') or 1
        page_obj = paginator.get_page(page_number)
        diff_preview = [
            {
                'rule': diff['rule'],
                'fields': [
                    {'name': name, 'old': old, 'new': new}
                    for name, (old, new) in diff['fields'].items()
                ],
            }
            for diff in page_obj.object_list
        ]
        context = {
            **_admin_page_context(self, request, 'Re-parse all rules from source_text'),
            'scanned': scanned,
            'changed': preview['changed'],
            'unchanged': preview['unchanged'],
            'unparseable': preview['unparseable'],
            'match_type_skip': preview['match_type_skip'],
            'diff_preview': diff_preview,
            'page_obj': page_obj,
            'paginator': paginator,
        }
        return TemplateResponse(
            request,
            'admin/fixlist/classificationrule/reparse_all.html',
            context,
        )

    def duplicates_view(self, request):
        qs = ClassificationRule.objects.reparseable().select_related('owner')

        if request.method == 'POST':
            raw_ids = request.POST.getlist('disable')
            ids = []
            for raw in raw_ids:
                try:
                    ids.append(int(raw))
                except (TypeError, ValueError):
                    continue
            action = 'delete' if 'action_delete' in request.POST else 'disable'
            count = 0
            if ids:
                touched_owner_ids = set(
                    ClassificationRule.objects.filter(pk__in=ids)
                    .exclude(owner_id__isnull=True)
                    .values_list('owner_id', flat=True)
                )
                if action == 'delete':
                    count, _ = ClassificationRule.objects.filter(pk__in=ids).delete()
                else:
                    count = ClassificationRule.objects.filter(
                        pk__in=ids, is_enabled=True
                    ).update(is_enabled=False)
                if count:
                    _invalidate_for_owner_ids(touched_owner_ids)
            verb = 'Deleted' if action == 'delete' else 'Disabled'
            self.message_user(
                request,
                f"{verb} {count} rule(s).",
                level=messages.SUCCESS if count else messages.INFO,
            )
            return HttpResponseRedirect(
                reverse('admin:fixlist_classificationrule_duplicates')
            )

        groups = find_rule_duplicates(qs)
        total_rules = sum(len(g) for g in groups)

        from django.core.paginator import Paginator
        paginator = Paginator(groups, 25)
        page_obj = paginator.get_page(request.GET.get('page') or 1)

        context = {
            **_admin_page_context(self, request, 'Find duplicate rules'),
            'scanned': qs.count(),
            'group_count': len(groups),
            'rule_count': total_rules,
            'group_page': page_obj.object_list,
            'page_obj': page_obj,
            'paginator': paginator,
        }
        return TemplateResponse(
            request,
            'admin/fixlist/classificationrule/duplicates.html',
            context,
        )

    def bad_regex_view(self, request):
        from . import analyzer as _analyzer
        from . import regex_bench
        from .rule_sets import SHARED_RULE_SET_KEY

        threshold_ms_raw = request.GET.get('threshold_ms')
        try:
            threshold_ms = float(threshold_ms_raw) if threshold_ms_raw else regex_bench.SLOW_THRESHOLD_MS
        except (TypeError, ValueError):
            threshold_ms = regex_bench.SLOW_THRESHOLD_MS
        threshold_s = threshold_ms / 1000.0

        buckets = _analyzer._get_cached_rule_buckets(SHARED_RULE_SET_KEY)
        # Rules with conditions sit in a matcher set of their own but run on
        # every line just the same, so they are probed too.
        conditional = buckets.get('__conditional') or {}
        fallback = list(buckets[ClassificationRule.MATCH_REGEX]) + list(
            conditional.get(ClassificationRule.MATCH_REGEX) or []
        )
        re2_rules = list(buckets.get('__regex_set_rules') or []) + list(conditional.get('__regex_set_rules') or [])
        total_regex_rules = ClassificationRule.objects.filter(
            match_type=ClassificationRule.MATCH_REGEX,
            is_enabled=True,
        ).count()

        results = []
        for rule, compiled in fallback:
            worst_time, worst_label, total_time = regex_bench.worst_input(compiled, threshold_s)
            results.append({
                'rule': rule,
                'worst_ms': worst_time * 1000.0,
                'worst_label': worst_label,
                'total_ms': total_time * 1000.0,
                'is_slow': worst_time >= threshold_s,
            })

        results.sort(key=lambda r: -r['worst_ms'])

        upload_id = (request.GET.get('upload_id') or '').strip()
        upload_results = []
        upload_log = None
        upload_error = ''
        upload_line_count = 0
        if upload_id:
            try:
                upload_log = UploadedLog.objects.get(upload_id=upload_id)
            except UploadedLog.DoesNotExist:
                upload_error = f'No upload with upload_id "{upload_id}".'
            else:
                lines = regex_bench.non_empty_lines(upload_log.content)
                upload_line_count = len(lines)
                for rule, compiled in fallback:
                    total_elapsed, worst_line_time, worst_line = regex_bench.replay_lines(compiled, lines)
                    upload_results.append({
                        'rule': rule,
                        'total_ms': total_elapsed * 1000.0,
                        'worst_line_ms': worst_line_time * 1000.0,
                        'worst_line': worst_line[:200],
                        'is_slow': worst_line_time >= threshold_s,
                    })
                upload_results.sort(key=lambda r: -r['total_ms'])

        slow_count = sum(1 for r in results if r['is_slow'])
        context = {
            **_admin_page_context(self, request, 'Bad regex rules (catastrophic backtracking candidates)'),
            'total_regex_rules': total_regex_rules,
            're2_count': len(re2_rules),
            'fallback_count': len(fallback),
            'threshold_ms': threshold_ms,
            'results': results[:50],
            'slow_count': slow_count,
            'has_more': len(results) > 50,
            'total_results': len(results),
            'upload_id': upload_id,
            'upload_log': upload_log,
            'upload_error': upload_error,
            'upload_line_count': upload_line_count,
            'upload_results': upload_results[:50],
        }
        return TemplateResponse(
            request,
            'admin/fixlist/classificationrule/bad_regex.html',
            context,
        )

    def import_rules_view(self, request):
        if request.method == 'POST':
            form = RuleImportForm(request.POST, request.FILES)
            if form.is_valid():
                rules_text = form.cleaned_data.get('rules_text', '')
                rules_file = form.cleaned_data.get('rules_file')
                status = form.cleaned_data['status']
                source_name = form.cleaned_data.get('source_name', '').strip()

                lines = []
                if rules_text:
                    lines.extend(rules_text.splitlines())

                if rules_file:
                    file_content = rules_file.read().decode('utf-8', errors='ignore')
                    lines.extend(file_content.splitlines())
                    if not source_name:
                        source_name = rules_file.name

                result = import_rules_from_lines(
                    lines,
                    status=status,
                    source_name=source_name,
                    owner=request.user,
                )
                self.message_user(
                    request,
                    (
                        'Import complete: '
                        f"created={result['created']}, "
                        f"updated={result['updated']}, "
                        f"skipped={result['skipped']}, "
                        f"invalid={result['invalid']}"
                    ),
                    level=messages.SUCCESS,
                )

                if result['errors']:
                    self.message_user(
                        request,
                        'Some lines were invalid. First error: ' + result['errors'][0],
                        level=messages.WARNING,
                    )

                changelist_url = reverse('admin:fixlist_classificationrule_changelist')
                return HttpResponseRedirect(changelist_url)
        else:
            form = RuleImportForm()

        context = {
            **_admin_page_context(self, request, 'Import classification rules'),
            'form': form,
        }
        return TemplateResponse(request, 'admin/fixlist/classificationrule/import_rules.html', context)

    def import_malext_extensions_view(self, request):
        if request.method == 'POST':
            form = MalextBulkUploadForm(request.POST, request.FILES)
            if form.is_valid():
                csv_file = form.cleaned_data['csv_file']
                raw = csv_file.read().decode('utf-8-sig', errors='ignore')
                reader = csv.DictReader(io.StringIO(raw))

                rows_scanned = 0
                invalid_skipped = 0
                within_file_dupe_skipped = 0
                collected = {}  # extid -> (status, description)

                for row in reader:
                    rows_scanned += 1
                    extid = (row.get('extension_id') or '').strip()
                    if not extid:
                        continue
                    if not EXT_ID_RE.match(extid):
                        invalid_skipped += 1
                        continue
                    if extid in collected:
                        within_file_dupe_skipped += 1
                        continue
                    name = _normalize_malext_name(row.get('name'))
                    reason = (row.get('reason') or '').strip()
                    collected[extid] = (
                        _status_for_malext_reason(reason),
                        _build_malext_description(name, reason),
                    )

                # An extension ID counts as already covered when it shows up in
                # any existing rule, either as the whole source text or embedded
                # in a path such as ...\User Data\profile\Extensions\<extid>.
                seen_ids = set()
                for source_text, filepath in ClassificationRule.objects.values_list(
                    'source_text', 'filepath'
                ).iterator():
                    for field in (source_text, filepath):
                        if field:
                            seen_ids.update(EXT_ID_TOKEN_RE.findall(field))

                priority = ClassificationRule.default_priority_for(
                    ClassificationRule.MATCH_SUBSTRING
                )
                to_create = [
                    ClassificationRule(
                        owner=request.user,
                        status=status,
                        match_type=ClassificationRule.MATCH_SUBSTRING,
                        source_text=extid,
                        description=description,
                        source_name=MALEXT_SOURCE_NAME,
                        priority=priority,
                    )
                    for extid, (status, description) in collected.items()
                    if extid not in seen_ids
                ]
                duplicate_skipped = len(collected) - len(to_create)
                created_malware = sum(
                    1
                    for rule in to_create
                    if rule.status == ClassificationRule.STATUS_MALWARE
                )

                if to_create:
                    created = ClassificationRule.objects.bulk_create(to_create, batch_size=1000)
                    # bulk_create sends no signals, so auto-apply tags are added here.
                    auto_tag_rules(created)
                    invalidate_for_rule_owner(request.user)

                self.message_user(
                    request,
                    (
                        f'malext.io import complete: '
                        f'scanned={rows_scanned}, '
                        f'created_malware={created_malware}, '
                        f'created_pup={len(to_create) - created_malware}, '
                        f'skipped_duplicate={duplicate_skipped}, '
                        f'skipped_within_file={within_file_dupe_skipped}, '
                        f'skipped_invalid={invalid_skipped}'
                    ),
                    level=messages.SUCCESS if to_create else messages.INFO,
                )
                return HttpResponseRedirect(
                    reverse('admin:fixlist_classificationrule_changelist')
                )
        else:
            form = MalextBulkUploadForm()

        context = {
            **_admin_page_context(self, request, 'Import malext.io extension IDs'),
            'form': form,
        }
        return TemplateResponse(
            request,
            'admin/fixlist/classificationrule/import_malext_extensions.html',
            context,
        )


@admin.register(FixlistSnippet)
class FixlistSnippetAdmin(admin.ModelAdmin):
    list_display = ('name', 'owner', 'updated_at')
    list_filter = ('owner',)
    search_fields = ('name', 'content')
    readonly_fields = ('created_at', 'updated_at')
    fields = ('owner', 'name', 'content', 'created_at', 'updated_at')


@admin.register(Speech)
class SpeechAdmin(admin.ModelAdmin):
    list_display = ('name', 'owner', 'category', 'is_shared', 'updated_at')
    list_filter = ('owner', 'category', 'is_shared')
    search_fields = ('name', 'content')
    readonly_fields = ('created_at', 'updated_at')
    fields = ('owner', 'name', 'category', 'content', 'is_shared', 'created_at', 'updated_at')


@admin.register(UploadedLog)
class UploadedLogAdmin(admin.ModelAdmin):
    list_display = ('upload_id', 'forum_username', 'log_type', 'is_incomplete', 'is_protected', 'created_by', 'recipient_user', 'created_at')
    list_filter = ('log_type', 'is_incomplete', 'is_protected', 'is_spam', 'created_at')
    search_fields = ('upload_id', 'forum_username', 'original_filename')
    readonly_fields = ('upload_id', 'content_hash', 'detected_encoding', 'created_at', 'updated_at')
    fieldsets = (
        (None, {
            'fields': ('upload_id', 'forum_username', 'original_filename', 'log_type', 'is_incomplete', 'is_protected', 'is_spam', 'spam_rule', 'created_by', 'recipient_user'),
        }),
        ('Content', {
            'fields': ('content', 'content_hash', 'detected_encoding'),
            'classes': ('collapse',),
        }),
        ('Analysis Stats', {
            'fields': (
                'total_line_count',
                'count_malware', 'count_pup', 'count_clean', 'count_alert', 'count_warning',
                'count_grayware', 'count_security', 'count_info', 'count_junk', 'count_unknown',
                'fixlog_total', 'fixlog_success', 'fixlog_not_found', 'fixlog_error',
            ),
            'classes': ('collapse',),
        }),
        ('Timestamps', {'fields': ('created_at', 'updated_at', 'deleted_at')}),
    )
    change_list_template = 'admin/fixlist/uploadedlog/change_list.html'

    def get_urls(self):
        urls = super().get_urls()
        custom_urls = [
            path(
                'reanalyze/',
                self.admin_site.admin_view(self.reanalyze_view),
                name='fixlist_uploadedlog_reanalyze',
            ),
            path(
                'same-users/',
                self.admin_site.admin_view(self.same_users_view),
                name='fixlist_uploadedlog_same_users',
            ),
            path(
                'rebuild-rows/',
                self.admin_site.admin_view(self.rebuild_rows_view),
                name='fixlist_uploadedlog_rebuild_rows',
            ),
        ]
        return custom_urls + urls

    def rebuild_rows_view(self, request):
        """Start manage.py rebuild_analysis_rows in the background: after a deploy
        that adds derived analysis rows, for analyses the old release wrote."""
        if not self.has_change_permission(request):
            raise PermissionDenied
        if request.method == 'POST':
            pid = start_rebuild_rows_process()
            self.message_user(
                request,
                f'Started rebuilding the analysis rows in the background (pid {pid}). '
                'Progress is written to the server log.',
                level=messages.SUCCESS,
            )
            return HttpResponseRedirect(reverse('admin:fixlist_uploadedlog_changelist'))
        context = {
            **_admin_page_context(self, request, 'Rebuild analysis rows'),
            'analysis_count': UploadedLogAnalysis.objects.count(),
        }
        return TemplateResponse(request, 'admin/fixlist/uploadedlog/rebuild_rows.html', context)

    # The form's value for every log type: no log type is called that.
    ALL_LOG_TYPES = '__all__'

    def reanalyze_view(self, request):
        """Start a background reanalysis of every log of one type, or of all (manage.py reanalyze_logs)."""
        if not self.has_change_permission(request):
            raise PermissionDenied
        log_types = list(
            UploadedLog.objects.live()
            .values('log_type').annotate(count=Count('pk')).order_by('log_type')
        )

        if request.method == 'POST':
            log_type = request.POST.get('log_type', '')
            only_untagged = request.POST.get('only_untagged') == 'on'
            all_types = log_type == self.ALL_LOG_TYPES
            if not all_types and log_type not in {row['log_type'] for row in log_types}:
                self.message_user(request, 'Choose a log type from the list.', level=messages.ERROR)
                return HttpResponseRedirect(reverse('admin:fixlist_uploadedlog_reanalyze'))
            pid = start_reanalysis_process(None if all_types else log_type, only_untagged)
            kind = 'all' if all_types else log_type
            qualifier = ' without tags' if only_untagged else ''
            self.message_user(
                request,
                f'Started reanalysis of {kind} logs{qualifier} in the background (pid {pid}). '
                'Progress is written to the server log.',
                level=messages.SUCCESS,
            )
            return HttpResponseRedirect(reverse('admin:fixlist_uploadedlog_changelist'))

        context = {
            **_admin_page_context(self, request, 'Reanalyze logs by type'),
            'log_types': log_types,
            'all_log_types': self.ALL_LOG_TYPES,
            'total_count': sum(row['count'] for row in log_types),
        }
        return TemplateResponse(request, 'admin/fixlist/uploadedlog/reanalyze.html', context)

    def same_users_view(self, request):
        """Forum names whose logs come from the same machine (username_merge),
        and renaming a group's names to one: logs, fixlists, cases, stats."""
        if not self.has_change_permission(request):
            raise PermissionDenied
        page_url = reverse('admin:fixlist_uploadedlog_same_users')

        if request.method == 'POST':
            names = [name for name in dict.fromkeys(request.POST.getlist('names')) if name]
            target = request.POST.get('target', '')
            if target == '__custom__':
                target = request.POST.get('custom_target', '')
            target = clean_forum_username(target)
            if target is None:
                self.message_user(request, 'The new name must be 1-100 characters.', level=messages.ERROR)
                return HttpResponseRedirect(page_url)
            # Names are compared ignoring case (forum_names).
            old_names = [name for name in names if name_key(name) != name_key(target)]
            if not old_names:
                self.message_user(request, 'Choose at least one name other than the new one.', level=messages.ERROR)
                return HttpResponseRedirect(page_url)
            known = {name_key(name) for name in UploadedLog.objects.live().filter(name_q('forum_username', old_names))
                     .values_list('forum_username', flat=True)}
            unknown = [name for name in old_names if name_key(name) not in known]
            if unknown:
                self.message_user(
                    request, f'No logs are uploaded under {", ".join(unknown)}.', level=messages.ERROR,
                )
                return HttpResponseRedirect(page_url)
            counts = rename_forum_usernames(old_names, target)
            self.message_user(
                request,
                f'Renamed {", ".join(old_names)} to {target}: {counts["logs"]} logs, '
                f'{counts["fixlists"]} fixlists, {counts["cases"]} cases.',
                level=messages.SUCCESS,
            )
            return HttpResponseRedirect(page_url)

        context = {
            **_admin_page_context(self, request, 'Same users under several forum names'),
            'groups': same_user_groups(),
        }
        return TemplateResponse(request, 'admin/fixlist/uploadedlog/same_users.html', context)


@admin.register(LogTypeDetectionRule)
class LogTypeDetectionRuleAdmin(admin.ModelAdmin):
    list_display = ('name', 'log_type', 'scope', 'priority', 'is_enabled', 'is_builtin', 'updated_at')
    list_filter = ('log_type', 'is_enabled', 'is_builtin', 'scope')
    search_fields = ('name', 'pattern', 'notes')
    readonly_fields = ('created_at', 'updated_at', 'created_by')
    fieldsets = (
        (None, {'fields': ('name', 'log_type', 'pattern', 'scope', 'priority', 'is_enabled', 'is_builtin', 'notes')}),
        ('Audit', {'fields': ('created_by', 'created_at', 'updated_at')}),
    )

    def save_model(self, request, obj, form, change):
        if not change and not obj.created_by_id:
            obj.created_by = request.user
        super().save_model(request, obj, form, change)


@admin.register(SpamFilterRule)
class SpamFilterRuleAdmin(admin.ModelAdmin):
    list_display = ('name', 'is_enabled', 'min_content_length', 'max_content_length', 'ignore_case', 'updated_at')
    list_filter = ('is_enabled', 'ignore_case')
    search_fields = ('name', 'notes', 'content_pattern', 'username_pattern', 'filename_pattern')
    readonly_fields = ('created_at', 'updated_at', 'created_by')

    def save_model(self, request, obj, form, change):
        if not change and not obj.created_by_id:
            obj.created_by = request.user
        super().save_model(request, obj, form, change)


@admin.register(SpamFilterHit)
class SpamFilterHitAdmin(admin.ModelAdmin):
    list_display = ('created_at', 'rule_name', 'upload_id_text', 'source', 'forum_username', 'log_type', 'content_length', 'restored_at')
    list_filter = ('source', 'log_type', 'created_at')
    search_fields = ('rule_name', 'upload_id_text', 'forum_username', 'original_filename')

    def has_add_permission(self, request):
        return False

    def has_change_permission(self, request, obj=None):
        return False


class InfectionCaseLogInline(admin.TabularInline):
    model = InfectionCaseLog
    extra = 0
    raw_id_fields = ('uploaded_log', 'added_by')
    readonly_fields = ('added_at',)


class InfectionCaseFixlistInline(admin.TabularInline):
    model = InfectionCaseFixlist
    extra = 0
    raw_id_fields = ('fixlist', 'added_by')
    readonly_fields = ('added_at',)


class InfectionCaseNoteInline(admin.TabularInline):
    model = InfectionCaseNote
    extra = 0
    raw_id_fields = ('created_by', 'anchor_log', 'anchor_note')
    readonly_fields = ('created_at', 'updated_at')


@admin.register(InfectionCase)
class InfectionCaseAdmin(admin.ModelAdmin):
    list_display = ('case_id', 'username', 'owner', 'status', 'auto_assign_new_items', 'created_at')
    list_filter = ('status', 'auto_assign_new_items', 'created_at')
    search_fields = ('case_id', 'username', 'symptom_description', 'owner__username')
    readonly_fields = ('case_id', 'created_at', 'updated_at')
    fields = ('case_id', 'owner', 'username', 'symptom_description', 'reference_url', 'status', 'auto_assign_new_items', 'created_at', 'updated_at', 'deleted_at')
    inlines = [InfectionCaseLogInline, InfectionCaseFixlistInline, InfectionCaseNoteInline]


@admin.register(InfectionCaseLog)
class InfectionCaseLogAdmin(admin.ModelAdmin):
    list_display = ('case', 'uploaded_log', 'added_by', 'added_at')
    list_filter = ('added_at',)
    search_fields = ('case__case_id', 'uploaded_log__upload_id')
    raw_id_fields = ('case', 'uploaded_log', 'added_by')
    readonly_fields = ('added_at',)


@admin.register(InfectionCaseFixlist)
class InfectionCaseFixlistAdmin(admin.ModelAdmin):
    list_display = ('case', 'fixlist', 'added_by', 'added_at')
    list_filter = ('added_at',)
    search_fields = ('case__case_id',)
    raw_id_fields = ('case', 'fixlist', 'added_by')
    readonly_fields = ('added_at',)


@admin.register(InfectionCaseNote)
class InfectionCaseNoteAdmin(admin.ModelAdmin):
    list_display = ('case', 'short_content', 'created_by', 'created_at')
    list_filter = ('created_at',)
    search_fields = ('case__case_id', 'content')
    raw_id_fields = ('case', 'created_by', 'anchor_log', 'anchor_note')
    readonly_fields = ('created_at', 'updated_at')
    fields = ('case', 'anchor_log', 'anchor_note', 'content', 'created_by', 'created_at', 'updated_at', 'deleted_at')

    def short_content(self, obj):
        return obj.content[:80] + '...' if len(obj.content) > 80 else obj.content
    short_content.short_description = 'Content'


@admin.register(ParsedFilepathExclusion)
class ParsedFilepathExclusionAdmin(admin.ModelAdmin):
    form = PathExclusionForm
    change_list_template = 'admin/fixlist/parsedfilepathexclusion/change_list.html'
    list_display = ('normalized_filepath', 'is_enabled', 'updated_at')
    list_filter = ('is_enabled',)
    search_fields = ('normalized_filepath', 'note')
    readonly_fields = ('created_at', 'updated_at')
    fields = ('normalized_filepath', 'note', 'is_enabled', 'created_at', 'updated_at')

    # The exclusions are part of the analyzer's rule buckets: drop them on every change.
    def save_model(self, request, obj, form, change):
        super().save_model(request, obj, form, change)
        invalidate_rule_buckets_cache(None)

    def delete_model(self, request, obj):
        super().delete_model(request, obj)
        invalidate_rule_buckets_cache(None)

    def delete_queryset(self, request, queryset):
        super().delete_queryset(request, queryset)
        invalidate_rule_buckets_cache(None)

    def get_urls(self):
        return [
            path(
                'add-several/',
                self.admin_site.admin_view(self.add_several_view),
                name='fixlist_parsedfilepathexclusion_add_several',
            ),
        ] + super().get_urls()

    def add_several_view(self, request):
        """Add one exclusion per pasted line; paths already listed are left as they are."""
        if not self.has_add_permission(request):
            raise PermissionDenied
        form = PathExclusionsAddForm(request.POST or None)
        if request.method == 'POST' and form.is_valid():
            paths = form.cleaned_data['paths']
            rows = _listed_exclusions()
            listed = [rows[file_path] for file_path in paths if file_path in rows]
            with transaction.atomic():
                for file_path in paths:
                    if file_path not in rows:
                        added = ParsedFilepathExclusion.objects.create(
                            normalized_filepath=file_path, note=form.cleaned_data['note'],
                        )
                        self.log_addition(request, added, 'Added with several paths.')
            invalidate_rule_buckets_cache(None)
            self.message_user(request, f'{len(paths) - len(listed)} added, {len(listed)} already in the list.')
            if listed:
                self.message_user(
                    request,
                    'Already in the list: ' + ', '.join(
                        row.normalized_filepath + ('' if row.is_enabled else ' (disabled)') for row in listed
                    ),
                    level=messages.WARNING,
                )
            return HttpResponseRedirect(reverse('admin:fixlist_parsedfilepathexclusion_changelist'))
        context = {**_admin_page_context(self, request, 'Add several file path exclusions'), 'form': form}
        return TemplateResponse(request, 'admin/fixlist/parsedfilepathexclusion/add_several.html', context)


@admin.register(UserProfile)
class UserProfileAdmin(admin.ModelAdmin):
    """Helper profiles. Superusers only: the forced private rule set (training
    mode) must not be something a staff helper can switch off themselves."""

    list_display = ('user', 'rule_set_mode', 'force_private_rule_set', 'last_seen')
    list_filter = ('force_private_rule_set', 'rule_set_mode')
    search_fields = ('user__username',)
    autocomplete_fields = ('user',)
    fields = ('user', 'rule_set_mode', 'force_private_rule_set')
    actions = ('force_private_rule_set_action', 'release_private_rule_set_action')

    def _is_superuser(self, request):
        return request.user.is_active and request.user.is_superuser

    def has_module_permission(self, request):
        return self._is_superuser(request)

    def has_view_permission(self, request, obj=None):
        return self._is_superuser(request)

    def has_add_permission(self, request):
        return self._is_superuser(request)

    def has_change_permission(self, request, obj=None):
        return self._is_superuser(request)

    def has_delete_permission(self, request, obj=None):
        return False

    def get_readonly_fields(self, request, obj=None):
        return ('user',) if obj is not None else ()

    def save_model(self, request, obj, form, change):
        set_forced_private(obj, obj.force_private_rule_set)

    @admin.action(description='Force private rule set (training mode)')
    def force_private_rule_set_action(self, request, queryset):
        for profile in queryset.select_related('user'):
            set_forced_private(profile, True)
        self.message_user(request, f'{queryset.count()} helper(s) now train with their own rules only.', messages.SUCCESS)

    @admin.action(description='Release forced private rule set')
    def release_private_rule_set_action(self, request, queryset):
        for profile in queryset.select_related('user'):
            set_forced_private(profile, False)
        self.message_user(
            request,
            f'Released {queryset.count()} helper(s). Their mode stays private until they change it on their profile.',
            messages.SUCCESS,
        )


@admin.register(SiteConfig)
class SiteConfigAdmin(admin.ModelAdmin):
    list_display = ('__str__', 'guest_token_preview', 'api_enabled', 'centralbox_enabled', 'updated_at')
    readonly_fields = ('updated_at',)
    fields = (
        'guest_token', 'api_enabled',
        'centralbox_enabled', 'centralbox_paused_until', 'centralbox_pause_reason',
        'centralbox_auto_fresh_enabled', 'centralbox_auto_drainer_until',
        'updated_at',
    )
    change_list_template = 'admin/fixlist/siteconfig/change_list.html'

    def guest_token_preview(self, obj):
        token = obj.guest_token or ''
        if not token:
            return '(disabled)'
        if len(token) <= 8:
            return token
        return f'{token[:4]}…{token[-4:]}'

    guest_token_preview.short_description = 'guest token'

    def has_add_permission(self, request):
        return not SiteConfig.objects.exists()

    def has_delete_permission(self, request, obj=None):
        return False

    def get_urls(self):
        urls = super().get_urls()
        custom_urls = [
            path(
                'regenerate-guest-token/',
                self.admin_site.admin_view(self.regenerate_guest_token_view),
                name='fixlist_siteconfig_regenerate_guest_token',
            ),
            path(
                'clear-guest-token/',
                self.admin_site.admin_view(self.clear_guest_token_view),
                name='fixlist_siteconfig_clear_guest_token',
            ),
        ]
        return custom_urls + urls

    def regenerate_guest_token_view(self, request):
        if request.method != 'POST':
            return HttpResponseRedirect(reverse('admin:fixlist_siteconfig_changelist'))
        config = SiteConfig.get_solo()
        config.guest_token = SiteConfig.generate_guest_token()
        config.save()
        self.message_user(
            request,
            f'New guest token generated: {config.guest_token}',
            level=messages.SUCCESS,
        )
        return HttpResponseRedirect(reverse('admin:fixlist_siteconfig_changelist'))

    def clear_guest_token_view(self, request):
        if request.method != 'POST':
            return HttpResponseRedirect(reverse('admin:fixlist_siteconfig_changelist'))
        config = SiteConfig.get_solo()
        config.guest_token = ''
        config.save()
        self.message_user(request, 'Guest access disabled.', level=messages.SUCCESS)
        return HttpResponseRedirect(reverse('admin:fixlist_siteconfig_changelist'))
