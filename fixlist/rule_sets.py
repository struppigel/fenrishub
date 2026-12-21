"""Rule set scoping helpers.

A "rule set key" identifies which subset of `ClassificationRule` rows applies to
an analysis. Two keys exist today; more may follow.

  - 'shared'          : the global rule set = rules from users in shared mode
                        (plus users that have no UserProfile row at all).
  - 'private:<uid>'   : only rules owned by user <uid>.

Resolution rules:
  - For a viewer/owner: their `UserProfile.rule_set_mode` decides.
  - For an upload: the recipient_user's mode decides; unassigned uploads are
    'shared'.

A helper can turn off rule statuses for themselves (UserProfile.off_rule_statuses,
for training). What they are shown then has a key of its own, the viewer key:
'<rule set key>|off=<codes>', e.g. 'shared|off=B!'. Only pages that show an
analysis to that helper use it. Rules, conflicts, rule usage, counts and
statistics always go by the plain key, so nobody else is affected.
"""

from django.db.models import Q

from .status_types import STATUS_PRECEDENCE

SHARED_RULE_SET_KEY = 'shared'
PRIVATE_PREFIX = 'private:'
OFF_MARK = '|off='


def shared_rule_owners_q() -> Q:
    """Rules whose owner feeds the shared set: owners in shared mode and owners
    without a profile row (the rule_owner_fallback system user, historical accounts)."""
    return Q(owner__fenris_profile__rule_set_mode=SHARED_RULE_SET_KEY) | Q(owner__fenris_profile__isnull=True)


def resolve_user_rule_set_key(user) -> str:
    """Return the rule set key applicable to `user` as a viewer/owner."""
    if user is None or not getattr(user, 'is_authenticated', False):
        return SHARED_RULE_SET_KEY
    profile = getattr(user, 'fenris_profile', None)
    mode = getattr(profile, 'rule_set_mode', SHARED_RULE_SET_KEY) or SHARED_RULE_SET_KEY
    if mode == 'private':
        return f'{PRIVATE_PREFIX}{user.id}'
    return SHARED_RULE_SET_KEY


def resolve_effective_rule_set_key(uploaded_log) -> str:
    """Return the rule set key applied to analyses of `uploaded_log` for display."""
    return resolve_user_rule_set_key(uploaded_log.recipient_user)


def normalize_off_statuses(codes) -> str:
    """`codes` as stored in UserProfile.off_rule_statuses: known ones only, each
    once, in precedence order. Unknown (?) is no rule verdict to turn off."""
    return ''.join(code for code in STATUS_PRECEDENCE if code != '?' and code in codes)


def off_statuses(user) -> str:
    """The rule statuses `user` turned off for themselves ('' for guests)."""
    if user is None or not getattr(user, 'is_authenticated', False):
        return ''
    return normalize_off_statuses(getattr(getattr(user, 'fenris_profile', None), 'off_rule_statuses', ''))


def with_off_statuses(key: str, user) -> str:
    """The viewer key of `user` for the rule set `key`: `key` itself unless
    they turned statuses off."""
    codes = off_statuses(user)
    return f'{key}{OFF_MARK}{codes}' if codes else key


def resolve_viewer_rule_set_key(user) -> str:
    """The key of what `user` is shown: their rule set without the statuses they turned off."""
    return with_off_statuses(resolve_user_rule_set_key(user), user)


def split_viewer_key(key: str):
    """(rule set key, turned off statuses as a frozenset) of a viewer key."""
    base, _mark, codes = (key or '').partition(OFF_MARK)
    return base, frozenset(codes)


def drop_off_status_analyses(codes: str, leaving_user=None) -> None:
    """Delete the cached analyses without the statuses `codes`, unless a
    helper (other than `leaving_user`) still has exactly these turned off."""
    from .models import UploadedLogAnalysis, UserProfile

    if not codes:
        return
    users = UserProfile.objects.filter(off_rule_statuses=codes)
    if leaving_user is not None:
        users = users.exclude(user=leaving_user)
    if not users.exists():
        UploadedLogAnalysis.objects.filter(rule_set_key__endswith=f'{OFF_MARK}{codes}').delete()


def on_off_statuses_changed(old_codes: str) -> None:
    """After a helper changed which statuses they turned off: clear up the
    analyses of the old choice, off the request thread."""
    if not old_codes:
        return
    from django.conf import settings
    from . import background
    if getattr(settings, 'TESTING', False):
        drop_off_status_analyses(old_codes)
        return
    background.start(drop_off_status_analyses, old_codes, name='drop-off-status-analyses')


def rule_set_label(key: str) -> str:
    """'shared' or 'private': how a rule set key is named to users and API clients."""
    return 'shared' if split_viewer_key(key)[0] == SHARED_RULE_SET_KEY else 'private'


def parse_rule_set_key(key: str):
    """Parse a key string into (scope, user_id), a viewer key by its rule set.
    Unknown shapes fall back to shared."""
    key = split_viewer_key(key)[0]
    if not key or key == SHARED_RULE_SET_KEY:
        return (SHARED_RULE_SET_KEY, None)
    if key.startswith(PRIVATE_PREFIX):
        try:
            return ('private', int(key[len(PRIVATE_PREFIX):]))
        except ValueError:
            return (SHARED_RULE_SET_KEY, None)
    return (SHARED_RULE_SET_KEY, None)


def home_rule_set_key(owner) -> str:
    """The rule set `owner`'s rules decide verdicts in for the team: the shared
    one for an owner in shared mode or without a profile row (as
    shared_rule_owners_q), else the owner's private one."""
    return resolve_user_rule_set_key(owner)


def home_key_expression():
    """home_rule_set_key of each rule's owner, as an expression for annotating
    ClassificationRule querysets."""
    from django.db.models import Case, CharField, Value, When
    from django.db.models.functions import Cast, Concat

    return Case(
        When(shared_rule_owners_q(), then=Value(SHARED_RULE_SET_KEY)),
        default=Concat(Value(PRIVATE_PREFIX), Cast('owner_id', CharField())),
        output_field=CharField(),
    )


def keys_affected_by_owner(owner) -> list:
    """Rule set keys whose buckets depend on `owner`'s rules."""
    keys = [f'{PRIVATE_PREFIX}{owner.id}']
    if home_rule_set_key(owner) == SHARED_RULE_SET_KEY:
        keys.append(SHARED_RULE_SET_KEY)
    return keys


def invalidate_for_rule_owner(owner) -> None:
    """Invalidate in-memory buckets for `owner`'s keys.

    Persistent `UploadedLogAnalysis` rows are intentionally left in place.
    They will look briefly stale until the analyzer re-runs (which it does
    on every view), but the analyzer page renders them instantly while the
    fresh analysis runs in the background — much better UX than blanking
    every cached log every time any rule is edited.
    """
    from .analyzer import invalidate_rule_buckets_cache
    keys = keys_affected_by_owner(owner)
    for k in keys:
        invalidate_rule_buckets_cache(k)


def is_rule_restricted(user) -> bool:
    """True for a helper a superuser forced into their private rule set
    (training): they see no other owner's rules, nor verdicts of another
    rule set. Superusers and guests are never restricted."""
    if user is None or not getattr(user, 'is_authenticated', False) or user.is_superuser:
        return False
    try:
        profile = user.fenris_profile
    except Exception:  # RelatedObjectDoesNotExist: no profile row
        return False
    return bool(profile.force_private_rule_set)


def visible_uploads(user, queryset=None):
    """`queryset` (every upload by default) narrowed to the logs `user` may
    see: a restricted helper (is_rule_restricted) only the logs assigned to
    them, everyone else all of them. A None user (background work) sees all."""
    if queryset is None:
        from .models import UploadedLog
        queryset = UploadedLog.objects.all()
    if is_rule_restricted(user):
        return queryset.filter(recipient_user=user)
    return queryset


def can_see_upload(user, uploaded_log) -> bool:
    """Whether `user` may see `uploaded_log` (as visible_uploads)."""
    return not is_rule_restricted(user) or uploaded_log.recipient_user_id == user.id


def counts_visible_to(uploaded_log, user) -> bool:
    """Whether `user` may see `uploaded_log`'s count_* stats: they hold the
    recipient's verdicts, so a restricted helper sees them only on their own
    assigned logs (counted with their own rules)."""
    return not is_rule_restricted(user) or uploaded_log.recipient_user_id == user.id


def is_restricted_key(key: str) -> bool:
    """True when `key` is the private rule set of a restricted helper."""
    scope, user_id = parse_rule_set_key(key)
    if scope != 'private':
        return False
    from .models import UserProfile
    return UserProfile.objects.filter(
        user_id=user_id, force_private_rule_set=True, user__is_superuser=False,
    ).exists()


def set_forced_private(profile, forced: bool) -> None:
    """Force (or release) `profile`'s helper into their private rule set.

    Forcing makes the mode private and recomputes the stat counts of the
    helper's assigned logs off the request thread, so their chips show their
    own verdicts. Releasing leaves the mode private; the helper can switch it
    back on their profile page. Other unsaved changes to `profile` (an admin
    form's) are saved along with it."""
    stored = type(profile).objects.filter(pk=profile.pk).values('rule_set_mode', 'force_private_rule_set').first()
    old_mode = stored['rule_set_mode'] if stored else SHARED_RULE_SET_KEY
    was_forced = bool(stored and stored['force_private_rule_set'])
    profile.force_private_rule_set = forced
    profile.save()
    if old_mode != profile.rule_set_mode:
        on_user_rule_set_mode_changed(profile.user, old_mode, profile.rule_set_mode)
    if forced and not was_forced:
        from django.conf import settings
        from . import background
        if getattr(settings, 'TESTING', False):
            _recalculate_assigned_logs(profile.user_id)
            return
        background.start(_recalculate_assigned_logs, profile.user_id, name=f'forced-private-stats-{profile.user_id}')


def _recalculate_assigned_logs(user_id) -> None:
    from .models import UploadedLog
    for uploaded_log in UploadedLog.objects.filter(recipient_user_id=user_id).iterator():
        uploaded_log.recalculate_analysis_stats()


def on_user_rule_set_mode_changed(user, old_mode: str, new_mode: str) -> None:
    """Handle a profile rule_set_mode toggle by flushing in-memory buckets.

    See `invalidate_for_rule_owner` for why persistent cache rows are left
    in place rather than deleted.
    """
    from .analyzer import invalidate_rule_buckets_cache
    keys = [SHARED_RULE_SET_KEY, f'{PRIVATE_PREFIX}{user.id}']
    for k in keys:
        invalidate_rule_buckets_cache(k)
