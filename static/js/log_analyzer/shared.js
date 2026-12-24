let analyzedLines = [];
let copiedLineIndexes = new Set();
// The payload the shown lines were drawn from, as JSON, taken before
// applyAnalysisPayload changes its entries: a fresh analysis that comes back
// the same (the background re-scan after a cached one) is not drawn again.
let appliedAnalysisText = null;
const EDITABLE_STATUSES = ['B', 'P', 'C', '!', 'G', 'S', 'J', '?'];
// Status codes come from common.js (kept in step with fixlist/status_types.py).
const STATUS_CLASS_MAP = Fenris.status.cssClass;
const HIDE_CLASS_PREFIX = 'hide-';
const hiddenStatuses = new Set();
// An alert is not a line's status: its legend entry only counts, it hides nothing.
const ALL_LEGEND_STATUS_CLASSES = Object.values(STATUS_CLASS_MAP).filter((cls) => cls !== STATUS_CLASS_MAP.A);
const STATUS_LABEL_MAP = Fenris.status.label;
const STATUS_PRECEDENCE_ORDER = Fenris.status.precedence;
const MATCH_TYPE_LABEL_MAP = {
    exact: 'Exact line',
    parsed: 'Parsed',
    filepath: 'File path',
    substring: 'Substring',
    regex: 'Regex',
};
const PENDING_STATUS_STORAGE_KEY = 'fenrishub_pending_status_changes';
const CONFLICT_RESOLUTION_STORAGE_KEY = 'fenrishub_conflict_resolutions';
const CONFLICT_ACTION_UPDATE_EXISTING = 'update_existing_status';
const CONFLICT_ACTION_KEEP_BOTH = 'keep_both';
const CONFLICT_ACTION_KEEP_NEW_DISABLE_OTHER = 'keep_new_disable_other';
const CONFLICT_ACTION_DISCARD_NEW = 'discard_new';
const analyzerConfig = window.logAnalyzerConfig || {};
const GUEST_TOKEN = analyzerConfig.guestToken || '';

function withGuestToken(url) {
    if (!GUEST_TOKEN || !url) {
        return url;
    }
    const separator = url.indexOf('?') === -1 ? '?' : '&';
    return `${url}${separator}guest=${encodeURIComponent(GUEST_TOKEN)}`;
}

const ANALYZE_LOG_URL = withGuestToken(analyzerConfig.analyzeLogUrl || '');
const LINE_DETAILS_URL = withGuestToken(analyzerConfig.lineDetailsUrl || '');
const PREVIEW_RULE_CHANGES_URL = analyzerConfig.previewRuleChangesUrl || '';
const PERSIST_RULE_CHANGES_URL = analyzerConfig.persistRuleChangesUrl || '';
const CREATE_FIXLIST_URL = analyzerConfig.createFixlistUrl || '';
const EDIT_FIXLIST_ID = analyzerConfig.initialFixlistId || '';
const CURRENT_USERNAME = analyzerConfig.currentUsername || '';
const UPLOAD_LINK_HELPER_BASE = analyzerConfig.uploadLinkHelperBase || '';
const UPLOAD_LINK_GENERAL = analyzerConfig.uploadLinkGeneral || '';
const FIXLIST_SHARE_URL = analyzerConfig.fixlistShareUrl || '';

// The forum username of the upload currently loaded in the analyzer. Set from
// the upload content payload; cleared when the selection is cleared, so one
// case's user never bleeds into the next case's reply.
let currentForumUsername = '';

function setCurrentForumUsername(name) {
    currentForumUsername = String(name === null || name === undefined ? '' : name).trim();
}

// {COUNTER} numbers steps across the whole reply, not per speech, so several
// speeches inserted one after another compose into a single numbered list.
// Reset when the response is emptied (see the speech menu's transform) and
// carried in the analyzer draft so a restored half-written reply keeps counting
// from where it left off instead of repeating numbers.
const COUNTER_TOKEN = '{COUNTER}';
let speechCounter = 0;

function resetSpeechCounter() {
    speechCounter = 0;
}

function getSpeechCounter() {
    return speechCounter;
}

function setSpeechCounter(value) {
    const parsed = Number(value);
    speechCounter = Number.isFinite(parsed) && parsed > 0 ? Math.floor(parsed) : 0;
}

// Speeches carry placeholders that are resolved the moment one is inserted into
// the response panel — {USERNAME} depends on which upload is loaded right now,
// so this cannot be done server-side. Mirrors copyFrstFixMessage() in
// view_fixlist.html: a split/join global replace, no regex escaping needed.
//
// A token with no value is deliberately left in the text. A visible {USERNAME}
// is a prompt to fill it in; a silent "Hi ," or a link missing its ?u= is a
// message you send without noticing.
//
// {FIXLISTLINK} and {FRSTPATH} are never filled here, even when editing an
// existing fixlist: they are left for the server, which fills them when the
// fixlist is saved (_resolve_save_time_placeholders in views/fixlists.py).
function applySpeechPlaceholders(text) {
    // ?u= prefills the forum-username field on the upload form. It works on both
    // the per-helper and the general route (see upload_log_view).
    const prefilled = (base) =>
        `${base}?u=${encodeURIComponent(currentForumUsername)}`;

    const replacements = {};
    if (CURRENT_USERNAME) {
        replacements['{HELPERNAME}'] = CURRENT_USERNAME;
    }
    if (currentForumUsername) {
        replacements['{USERNAME}'] = currentForumUsername;
    }
    if (UPLOAD_LINK_HELPER_BASE) {
        replacements['{UPLOADLINK_HELPER}'] = UPLOAD_LINK_HELPER_BASE;
        if (currentForumUsername) {
            replacements['{UPLOADLINK_HELPER_PREFILLED}'] = prefilled(UPLOAD_LINK_HELPER_BASE);
        }
    }
    if (UPLOAD_LINK_GENERAL) {
        replacements['{UPLOADLINK_GENERAL}'] = UPLOAD_LINK_GENERAL;
        if (currentForumUsername) {
            replacements['{UPLOADLINK_GENERAL_PREFILLED}'] = prefilled(UPLOAD_LINK_GENERAL);
        }
    }

    // Note the closing brace is part of each token, so {UPLOADLINK_HELPER} is
    // not a substring of {UPLOADLINK_HELPER_PREFILLED} and replacement order
    // cannot corrupt the longer name. test_speech_placeholders.html locks this in.
    let result = String(text === null || text === undefined ? '' : text);

    // Counted first, so it numbers only what the speech's author wrote — a
    // {COUNTER} arriving via some other placeholder's value stays literal, the
    // same way substituted values are never rescanned for further tokens.
    const segments = result.split(COUNTER_TOKEN);
    if (segments.length > 1) {
        result = segments.reduce((acc, segment) => `${acc}${++speechCounter}${segment}`);
    }

    Object.keys(replacements).forEach((token) => {
        result = result.split(token).join(replacements[token]);
    });
    // Last, so the generated sections are never scanned for other tokens.
    return fillAccountAdvice(result);
}

// {ACCOUNT_ADVICE}: the software-specific sections of a "secure your accounts"
// reply that fit the loaded log (Steam installed -> the Steam section, ...).
// The server picks them (fixlist/account_advice.py) and serves them with the
// analysis as `account_advice`, for FRST and Addition logs only; without one
// (no log loaded, another log type) the token stays, like any token without a
// value. When nothing fits, the token's line goes, and with it one of the
// blank lines around it, so the reply keeps a single gap.
// The log page fills it on the server (fill_account_advice): keep both the same.
const ACCOUNT_ADVICE_TOKEN = '{ACCOUNT_ADVICE}';

function currentAccountAdvice() {
    const payload = typeof lastAnalysisPayload !== 'undefined' ? lastAnalysisPayload : null;
    const advice = payload && payload.account_advice;
    return advice && typeof advice.text === 'string' ? advice : null;
}

function fillAccountAdvice(text) {
    if (!text.includes(ACCOUNT_ADVICE_TOKEN)) {
        return text;
    }
    const advice = currentAccountAdvice();
    if (!advice) {
        return text;
    }
    if (advice.text) {
        return text.split(ACCOUNT_ADVICE_TOKEN).join(advice.text);
    }
    const lines = text.split('\n');
    const kept = [];
    for (let index = 0; index < lines.length; index += 1) {
        if (lines[index].trim() !== ACCOUNT_ADVICE_TOKEN) {
            kept.push(lines[index].split(ACCOUNT_ADVICE_TOKEN).join(''));
            continue;
        }
        const blankBefore = kept.length > 0 && kept[kept.length - 1].trim() === '';
        const blankAfter = index + 1 < lines.length && lines[index + 1].trim() === '';
        if (blankBefore && blankAfter) {
            index += 1;
        }
    }
    return kept.join('\n');
}

// The other direction, used when a marked passage of an already written reply
// is captured as a new speech: swap the concrete values back out for their
// tokens so the speech is reusable on the next case instead of naming this one.
//
// Order is load-bearing. Each prefilled link contains its own base URL as a
// prefix and the forum username inside its ?u= query, so links must be
// reversed before their bases and both before the usernames - otherwise a
// half-tokenised URL comes out the far end.
//
// {COUNTER} is deliberately never reproduced. A digit in written prose is far
// more likely to be a real number than a step counter, and a speech that
// silently renumbers text the analyst wrote is worse than one that does not.
function reverseSpeechPlaceholders(text) {
    const prefilled = (base) =>
        `${base}?u=${encodeURIComponent(currentForumUsername)}`;

    // An array, not an object: insertion order is the replacement order and
    // that ordering is the whole point here.
    const replacements = [];
    // First, like every whole URL: nothing shorter may be swapped out of it
    // before the link itself is.
    if (FIXLIST_SHARE_URL) {
        replacements.push([FIXLIST_SHARE_URL, '{FIXLISTLINK}']);
    }
    if (UPLOAD_LINK_HELPER_BASE) {
        if (currentForumUsername) {
            replacements.push([prefilled(UPLOAD_LINK_HELPER_BASE), '{UPLOADLINK_HELPER_PREFILLED}']);
        }
    }
    if (UPLOAD_LINK_GENERAL) {
        if (currentForumUsername) {
            replacements.push([prefilled(UPLOAD_LINK_GENERAL), '{UPLOADLINK_GENERAL_PREFILLED}']);
        }
    }
    if (UPLOAD_LINK_HELPER_BASE) {
        replacements.push([UPLOAD_LINK_HELPER_BASE, '{UPLOADLINK_HELPER}']);
    }
    if (UPLOAD_LINK_GENERAL) {
        replacements.push([UPLOAD_LINK_GENERAL, '{UPLOADLINK_GENERAL}']);
    }
    if (currentForumUsername) {
        replacements.push([currentForumUsername, '{USERNAME}']);
    }
    if (CURRENT_USERNAME) {
        replacements.push([CURRENT_USERNAME, '{HELPERNAME}']);
    }

    let result = String(text === null || text === undefined ? '' : text);
    replacements.forEach(([value, token]) => {
        if (!value) return;
        result = result.split(value).join(token);
    });
    return result;
}

const RULE_SUBMIT_TARGET_CREATE_FIXLIST = 'create_fixlist';
const RULE_SUBMIT_TARGET_RESCAN = 'rescan';
let statusPickerBusy = false;
let pendingStatusChanges = new Map();
// Rules queued from the entity lookup menu (a substring rule for an extension
// id, IP, url or domain). They share the pending-change lifecycle — preview,
// conflict review, "save rules" — but not the storage: pendingStatusChanges is
// keyed per log line and drives that line's displayed status, while a token rule
// belongs to no line and must survive a re-analysis that drops its log line.
let pendingTokenRules = new Map();
let pendingChangeSequence = 0;
let ruleDescriptionOverrides = new Map();
// Change id -> [{id, name, description}] picked in the rule review. Not part of
// the analyzer draft: a restored draft comes back without its review tags.
let ruleTagOverrides = new Map();
// Change id -> 'all' | [log type names] picked in the rule review; without one
// the server gives the rule its default scope for currentLogType.
let ruleLogTypeOverrides = new Map();
// The analyzed log's type (from the analysis payload): rules are scoped by log
// type, so line details and rule reviews are asked about this log's rules.
let currentLogType = '';
let removedRuleCandidateIds = new Set();
let expandedRuleCandidateId = null;
let ruleSubmitTarget = RULE_SUBMIT_TARGET_CREATE_FIXLIST;
let conflictWizardState = {
    queue: [],
    index: 0,
    resolutions: {},
    discardedRuleIds: new Set(),
};

const DATE_CLUSTER_TOLERANCE_MS = 10 * 60 * 1000;
const DATE_CLUSTER_STATUS_TO_BUCKET = { B: 'b', P: 'p', '!': 'w' };
let dateClusters = {
    b: { days: new Set(), stamps: [] },
    p: { days: new Set(), stamps: [] },
    w: { days: new Set(), stamps: [] },
};

function parseFrstDate(str) {
    if (typeof str !== 'string') {
        return null;
    }
    const trimmed = str.trim();
    const match = /^(\d{4})-(\d{2})-(\d{2})(?:\s+(\d{2}):(\d{2})(?::(\d{2}))?)?$/.exec(trimmed);
    if (!match) {
        return null;
    }
    const [, y, mo, d, h, mi, s] = match;
    const ymd = `${y}-${mo}-${d}`;
    if (h === undefined) {
        return { ymd, epochMs: null };
    }
    const epochMs = Date.UTC(
        Number(y),
        Number(mo) - 1,
        Number(d),
        Number(h),
        Number(mi),
        s !== undefined ? Number(s) : 0,
    );
    return { ymd, epochMs };
}

function recomputeDateClusters() {
    const next = {
        b: { days: new Set(), stamps: [] },
        p: { days: new Set(), stamps: [] },
        w: { days: new Set(), stamps: [] },
    };
    for (const entry of analyzedLines) {
        const bucketKey = DATE_CLUSTER_STATUS_TO_BUCKET[entry.dominant_status];
        if (!bucketKey) continue;
        const dates = Array.isArray(entry.dates) ? entry.dates : [];
        for (const raw of dates) {
            const parsed = parseFrstDate(raw);
            if (!parsed) continue;
            if (parsed.epochMs === null) continue;
            next[bucketKey].days.add(parsed.ymd);
            next[bucketKey].stamps.push({ ymd: parsed.ymd, epochMs: parsed.epochMs });
        }
    }
    dateClusters = next;
}

function classifyDateAgainstClusters(parsed) {
    if (!parsed) return null;
    for (const bucketKey of ['b', 'p', 'w']) {
        const bucket = dateClusters[bucketKey];
        if (parsed.epochMs !== null) {
            for (const seed of bucket.stamps) {
                if (seed.ymd === parsed.ymd
                    && Math.abs(seed.epochMs - parsed.epochMs) <= DATE_CLUSTER_TOLERANCE_MS) {
                    return bucketKey;
                }
            }
        } else if (bucket.days.has(parsed.ymd)) {
            return bucketKey;
        }
    }
    return null;
}

function safeParseJson(input, fallback) {
    try {
        return JSON.parse(input);
    } catch (error) {
        return fallback;
    }
}

function recomputePendingChangeSequence() {
    let maxSequence = 0;
    const visit = (change) => {
        const orderValue = Number(change && change.order);
        const idValue = Number(change && change.id);
        if (Number.isFinite(orderValue)) {
            maxSequence = Math.max(maxSequence, orderValue);
        }
        if (Number.isFinite(idValue)) {
            maxSequence = Math.max(maxSequence, idValue);
        }
    };
    pendingStatusChanges.forEach(visit);
    pendingTokenRules.forEach(visit);
    pendingChangeSequence = maxSequence;
}

// Everything the analyst has queued but not yet saved, line overrides and token
// rules alike. Drives the save button, the counter and the unsaved-work guard.
function totalPendingChangeCount() {
    return pendingStatusChanges.size + pendingTokenRules.size;
}

// Same key for the same (token, status) pair, so picking a status twice replaces
// the entry instead of queueing a duplicate.
function pendingTokenRuleKey(value, status) {
    return `${status}\u0000${value}`;
}

const TOKEN_RULE_LINE_PREFIX = 'SUBSTRING:';
// A queued token rule is saved as a substring rule with the default priority
// (DEFAULT_PRIORITY_BY_MATCH_TYPE in models.py) and color_whole_line off.
const SUBSTRING_RULE_PRIORITY = 7;

function statusPrecedenceRank(status) {
    const rank = STATUS_PRECEDENCE_ORDER.indexOf(status);
    return rank === -1 ? STATUS_PRECEDENCE_ORDER.length : rank;
}

function tokenRuleValue(change) {
    const line = (change && change.line) || '';
    return line.startsWith(TOKEN_RULE_LINE_PREFIX)
        ? line.slice(TOKEN_RULE_LINE_PREFIX.length)
        : '';
}

function strongestStatus(statuses) {
    return statuses.reduce((best, candidate) => (
        statusPrecedenceRank(candidate) < statusPrecedenceRank(best) ? candidate : best
    ));
}

// Paint order of the analyzer's line colouring (_resolve_line_paint in
// analyzer.py): every matching rule paints the line, lowest priority first, and
// at one priority the stronger status goes on top. Sorts top-down.
function comparePaintTopDown(a, b) {
    if (a.priority !== b.priority) {
        return b.priority - a.priority;
    }
    return statusPrecedenceRank(a.status) - statusPrecedenceRank(b.status);
}

function paintsAbove(layer, other) {
    return comparePaintTopDown(layer, other) < 0;
}

// Parts of [start, end) not in `covered` (sorted, disjoint [start, end] pairs).
function uncoveredParts(covered, start, end) {
    const parts = [];
    let cursor = start;
    for (const [coveredStart, coveredEnd] of covered) {
        if (coveredEnd <= cursor) continue;
        if (coveredStart >= end) break;
        if (coveredStart > cursor) {
            parts.push([cursor, coveredStart]);
        }
        cursor = coveredEnd;
        if (cursor >= end) break;
    }
    if (cursor < end) {
        parts.push([cursor, end]);
    }
    return parts;
}

function addCovered(covered, start, end) {
    const merged = [];
    let index = 0;
    while (index < covered.length && covered[index][1] < start) {
        merged.push(covered[index]);
        index += 1;
    }
    while (index < covered.length && covered[index][0] <= end) {
        start = Math.min(start, covered[index][0]);
        end = Math.max(end, covered[index][1]);
        index += 1;
    }
    merged.push([start, end]);
    return merged.concat(covered.slice(index));
}

// Adds partial paints to a line coloured by the server. `highlights` are the
// server's visible spans on top of `paintBase` (the whole-line colour, or null),
// each carrying the priority it was painted at; `layers` are the new
// {start, end, status, priority} paints. A new paint shows wherever it goes on
// top of what is visible there now -- adding paint can only cover, never reveal,
// so what the server left out is never needed. Returns the visible spans.
function overlayPartialPaint(paintBase, highlights, layers) {
    const candidates = [...highlights, ...layers].sort(comparePaintTopDown);
    let covered = [];
    const spans = [];
    for (const layer of candidates) {
        if (paintBase && !paintsAbove(layer, paintBase)) {
            break;  // this and everything after it is under the whole-line colour
        }
        uncoveredParts(covered, layer.start, layer.end).forEach(([start, end]) => {
            spans.push({ start, end, status: layer.status, priority: layer.priority });
        });
        covered = addCovered(covered, layer.start, layer.end);
    }

    spans.sort((a, b) => a.start - b.start);
    const merged = [];
    spans.forEach((span) => {
        const previous = merged[merged.length - 1];
        if (previous && previous.end === span.start
            && previous.status === span.status && previous.priority === span.priority) {
            previous.end = span.end;
        } else {
            merged.push(span);
        }
    });
    return merged;
}

// What the queued token rules would do to this line, or null when none of their
// tokens occurs in it. They are saved as matched-part substring rules at priority
// 7, so they always paint their tokens (where nothing higher covers them), but
// only take part in the verdict when priority 7 reaches the line's winning tier.
// Substring matching is case-sensitive server-side (`source_text in line`), so
// it is here too.
function tokenRuleEffectForEntry(entry) {
    if (!pendingTokenRules.size) {
        return null;
    }
    const line = (entry && entry.line) || '';
    if (!line) {
        return null;
    }

    const layers = [];
    pendingTokenRules.forEach((change) => {
        const value = tokenRuleValue(change);
        if (!value) {
            return;
        }
        let from = 0;
        let pos;
        while ((pos = line.indexOf(value, from)) !== -1) {
            layers.push({
                start: pos,
                end: pos + value.length,
                status: change.new_status,
                priority: SUBSTRING_RULE_PRIORITY,
            });
            from = pos + value.length;
        }
    });
    if (!layers.length) {
        return null;
    }

    const baseStatus = entry._baseDominantStatus || '?';
    const basePriority = entry._baseVerdictPriority;
    const tokenStatus = strongestStatus(layers.map((layer) => layer.status));
    let status = baseStatus;
    let affectsVerdict = true;
    if (baseStatus === '?' || basePriority == null || SUBSTRING_RULE_PRIORITY > basePriority) {
        status = tokenStatus;  // the tokens form the new winning tier
    } else if (SUBSTRING_RULE_PRIORITY === basePriority) {
        status = strongestStatus([baseStatus, tokenStatus]);  // they join it
    } else {
        affectsVerdict = false;  // a higher tier decides; the tokens only paint
    }

    return {
        status,
        affectsVerdict,
        highlights: overlayPartialPaint(entry._basePaintBase, entry._baseHighlights || [], layers),
    };
}

function queueTokenRule(value, status) {
    const key = pendingTokenRuleKey(value, status);
    const existing = pendingTokenRules.get(key);
    if (existing) {
        return existing;
    }

    pendingChangeSequence += 1;
    const change = {
        id: String(pendingChangeSequence),
        order: pendingChangeSequence,
        // The persist endpoint runs every pending change through parse_rule_line,
        // which forces match_type `substring` on a `SUBSTRING:` prefix. Without
        // it a bare token would be stored as an exact-line rule and match nothing.
        line: `SUBSTRING:${value}`,
        original_status: '?',
        new_status: status,
    };
    pendingTokenRules.set(key, change);
    return change;
}

function normalizePendingChangesForCurrentLines() {
    if (!pendingStatusChanges.size || !analyzedLines.length) {
        return;
    }

    const availableLineKeys = new Set(analyzedLines.map((entry) => pendingOverrideKeyForEntry(entry)));
    // A Spor block's first line -> its index, to read its block again.
    const blockHeads = new Map();
    analyzedLines.forEach((entry, index) => {
        if (entry._blockEntryType && (entry._blockStart === index || entry._blockStart === null)) {
            const key = pendingOverrideKeyForEntry(entry);
            if (!blockHeads.has(key)) blockHeads.set(key, index);
        }
    });
    const normalizedPending = new Map();
    pendingStatusChanges.forEach((change, key) => {
        const changeLine = change && typeof change.line === 'string' ? change.line : key;
        if (!availableLineKeys.has(changeLine)) {
            return;
        }
        const normalized = { ...change, line: changeLine };
        if (normalized.block_text) {
            if (blockHeads.has(changeLine)) {
                normalized.block_text = blockTextFor(blockHeads.get(changeLine));
            } else {
                delete normalized.block_text;
            }
        }
        normalizedPending.set(changeLine, normalized);
    });

    pendingStatusChanges = normalizedPending;
    recomputePendingChangeSequence();

    const validChangeIds = new Set(
        [...pendingStatusChanges.values(), ...pendingTokenRules.values()]
            .map((change) => String(change && change.id))
    );
    [...ruleDescriptionOverrides.keys()].forEach((changeId) => {
        if (!validChangeIds.has(String(changeId))) {
            ruleDescriptionOverrides.delete(changeId);
        }
    });
}

// Presence lookup over the fixlist text, used to keep the "copied" marks in
// sync. A replacement can span several lines (a browser extension becomes a
// `Comment:` plus the extension folder), so a plain per-line Set isn't enough —
// those have to be matched as a run of consecutive lines. Lives here rather than
// in analysis.js because the draft restore (draft_autosave.js) needs it too.
function buildFixlistPresence(value) {
    const lines = String(value || '').split('\n');
    const singles = new Set(lines.filter((segment) => segment.length > 0));
    return function has(text) {
        if (!text) return false;
        if (!text.includes('\n')) return singles.has(text);
        const block = text.split('\n');
        for (let start = 0; start + block.length <= lines.length; start++) {
            if (block.every((segment, offset) => lines[start + offset] === segment)) {
                return true;
            }
        }
        return false;
    };
}

// The newlines a speech or snippet menu puts before an insert after
// `textBefore`: it starts on a line of its own, and with `blankLine` (the
// second and later speeches of "insert all") an empty line sits above it.
function insertionPrefix(textBefore, blankLine = false) {
    const text = String(textBefore || '');
    if (!text) {
        return '';
    }
    if (!blankLine) {
        return text.endsWith('\n') ? '' : '\n';
    }
    if (text.endsWith('\n\n')) {
        return '';
    }
    return text.endsWith('\n') ? '\n' : '\n\n';
}

// Replace [start, end) in a textarea while keeping the browser's own undo
// history intact.
//
// Writing to .value directly is invisible to that history, which is why a bulk
// insert used to be un-undoable: Ctrl+Z had nothing to take back and the analyst
// had to delete the lines by hand. Going through execCommand makes the edit look
// like typing, so one call becomes exactly one undo step (and one redo step),
// and the 'input' event that fires keeps the copied-line highlighting and the
// draft autosave in sync for free.
function applyTextareaEdit(textarea, start, end, replacement) {
    if (!textarea) {
        return false;
    }
    const before = textarea.value;
    const expected = before.substring(0, start) + replacement + before.substring(end);
    if (expected === before) {
        return true;
    }

    textarea.focus();
    textarea.setSelectionRange(start, end);

    let accepted = false;
    try {
        accepted = replacement
            ? document.execCommand('insertText', false, replacement)
            : document.execCommand('delete');
    } catch (e) {
        accepted = false;
    }
    if (accepted && textarea.value === expected) {
        return true;
    }

    // The engine refused the command (or applied it differently than asked).
    // Falling back to a plain write costs the undo step but never loses the edit.
    textarea.value = expected;
    const caret = start + replacement.length;
    textarea.setSelectionRange(caret, caret);
    textarea.dispatchEvent(new Event('input', { bubbles: true }));
    return false;
}

function initializeCursorPosition() {
    const textarea = document.getElementById('selectedLines');
    const text = textarea.value;
    const marker = 'CloseProcesses:';
    const markerIndex = text.indexOf(marker);

    if (markerIndex !== -1) {
        const lineEndIndex = text.indexOf('\n', markerIndex);
        const cursorPos = lineEndIndex !== -1 ? lineEndIndex + 1 : markerIndex + marker.length;
        textarea.selectionStart = textarea.selectionEnd = cursorPos;
    }
}

function updateSaveChangesButtonState() {
    const saveChangesButton = document.getElementById('saveRulesRescanButton');
    const hasPendingChanges = totalPendingChangeCount() > 0;
    if (saveChangesButton) {
        saveChangesButton.classList.toggle('has-pending-changes', hasPendingChanges);
    }

    const bannerStatisticsEl = document.getElementById('bannerStatistics');
    if (bannerStatisticsEl && bannerStatisticsEl.textContent) {
        bannerStatisticsEl.textContent = bannerStatisticsEl.textContent.replace(
            /pending status changes: \d+/,
            `pending status changes: ${totalPendingChangeCount()}`
        );
    }
}

function updateSummary(summary, fallbackTotal = 0) {
    const totalLines = Number(summary.total_lines || fallbackTotal);
    const matchedLines = Number(summary.matched_lines || 0);
    const unknownLines = Number(summary.unknown_lines || 0);
    const pendingChanges = totalPendingChangeCount();
    const summaryEl = document.getElementById('analysisSummary');
    const bannerStatisticsEl = document.getElementById('bannerStatistics');
    const legendEl = document.getElementById('statusLegend');
    const summaryText = `lines: ${totalLines}, matched: ${matchedLines}, unknown: ${unknownLines}, pending status changes: ${pendingChanges}`;
    
    if (summaryEl) {
        summaryEl.textContent = summaryText;
    }
    if (bannerStatisticsEl) {
        bannerStatisticsEl.textContent = summaryText;
        bannerStatisticsEl.style.display = totalLines > 0 ? 'block' : 'none';
    }
    if (legendEl) {
        legendEl.hidden = false;
    }
    updateLegendCounts();
    updateSaveChangesButtonState();
}

function updateLegendCounts() {
    const counts = Object.create(null);
    analyzedLines.forEach((line) => {
        // css_class is presentational (the line text's colour, e.g. 'status-unknown'
        // when only a substring, regex match or path is coloured). The verdict is dominant_status —
        // count by that so the legend agrees with the uploads count, the matched
        // summary, and the bulk buttons.
        const cls = STATUS_CLASS_MAP[line.dominant_status] || 'status-unknown';
        counts[cls] = (counts[cls] || 0) + 1;
        // Lines an alert rule matched, on top of their verdict.
        if (Array.isArray(line.alert_rule_ids) && line.alert_rule_ids.length) {
            counts[STATUS_CLASS_MAP.A] = (counts[STATUS_CLASS_MAP.A] || 0) + 1;
        }
    });
    document.querySelectorAll('.legend-item').forEach((item) => {
        const countEl = item.querySelector('.legend-count');
        if (!countEl) {
            return;
        }
        const cls = item.dataset.statusClass || item.dataset.countClass;
        const count = counts[cls] || 0;
        countEl.textContent = `(${count})`;
    });
}

// Showing a legend status again: thousands of lines coming back at once (the
// 7000 unknown lines of a big log) block the page while the browser styles
// and lays them all out. Many lines are kept hidden by .reveal-pending
// instead and come back in batches, one per frame, starting at the view.
// A frame costs ~35-50 ms on a 7500-line log whatever the batch (the list's
// own layout): bigger batches only finish sooner (600: ~0.4 s for 7000 lines).
const REVEAL_AT_ONCE_MAX = 600;
const REVEAL_BATCH = 600;
let revealQueue = [];
let revealFrame = 0;
let revealWaiters = [];
let revealSchedule = (callback) => requestAnimationFrame(callback);

function finishReveal() {
    revealFrame = 0;
    const waiters = revealWaiters;
    revealWaiters = [];
    waiters.forEach((resolve) => resolve());
}

// One batch now, the next in the next frame. A hidden-again status empties
// the queue (hideStatusClasses): the scheduled frame then just finishes.
function revealNextBatch(batch) {
    revealFrame = 0;
    revealQueue.splice(0, batch).forEach((row) => row.classList.remove('reveal-pending'));
    if (revealQueue.length) {
        revealFrame = revealSchedule(() => revealNextBatch(batch)) || 1;
    } else {
        finishReveal();
    }
}

// The lines below the top of the view first (the view fills at once), then
// the ones above it, nearest first.
function revealOrder(container, rows) {
    const top = container.scrollTop;
    // At the very top the browser keeps no line in place (scroll anchoring
    // starts below 0): lines shown come in at the top of the view, in order.
    if (top <= 0) {
        return rows;
    }
    const wanted = new Set(rows);
    const below = [];
    const above = [];
    let pastTop = false;
    // One pass in document order (comparing positions row by row is quadratic).
    for (const child of container.children) {
        if (!pastTop && child.offsetHeight > 0 && child.offsetTop + child.offsetHeight > top) {
            pastTop = true;
        }
        if (wanted.has(child)) {
            (pastTop ? below : above).push(child);
        }
    }
    return below.concat(above.reverse());
}

// Lines about to be shown by a filter change (still hidden now): many of them
// are kept hidden by .reveal-pending, to come back in batches. Call it before
// the change, then the change, then startReveal(). `options.atOnceMax`,
// `options.batch` and `options.schedule` (instead of requestAnimationFrame) for tests.
function queueReveal(container, rows, options = {}) {
    const atOnceMax = options.atOnceMax ?? REVEAL_AT_ONCE_MAX;
    revealSchedule = options.schedule || ((callback) => requestAnimationFrame(callback));
    if (rows.length <= atOnceMax) {
        return;
    }
    // The order reads the layout: before anything changes it.
    const ordered = revealOrder(container, rows);
    // Still hidden by the filter: marking them costs no layout.
    ordered.forEach((row) => row.classList.add('reveal-pending'));
    revealQueue = revealQueue.concat(ordered);
}

// Resolves once every queued line is shown.
function startReveal(options = {}) {
    if (!revealQueue.length) {
        return Promise.resolve();
    }
    const done = new Promise((resolve) => revealWaiters.push(resolve));
    if (!revealFrame) {
        // The first batch right away: the lines in view come back in this frame.
        revealNextBatch(options.batch ?? REVEAL_BATCH);
    }
    return done;
}

// Shows the lines of `statusClasses` (legend status classes) again; resolves
// once all are shown. `options` as for queueReveal.
function showStatusClasses(container, statusClasses, options = {}) {
    const selector = statusClasses.map((sc) => `:scope > .log-line[data-verdict-class="${sc}"]`).join(', ');
    queueReveal(container, selector ? [...container.querySelectorAll(selector)] : [], options);
    statusClasses.forEach((sc) => container.classList.remove(HIDE_CLASS_PREFIX + sc));
    return startReveal(options);
}

// Takes `rows` out of the reveal queue (they are hidden again some other way).
function dropFromReveal(predicate) {
    if (!revealQueue.length) {
        return;
    }
    revealQueue = revealQueue.filter((row) => {
        if (!predicate(row)) {
            return true;
        }
        row.classList.remove('reveal-pending');
        return false;
    });
    if (!revealQueue.length && !revealFrame) {
        finishReveal();
    }
}

// Hides the lines of `statusClasses` again; any of them still waiting to be
// shown stop waiting (the legend class hides them anyway).
function hideStatusClasses(container, statusClasses) {
    statusClasses.forEach((sc) => container.classList.add(HIDE_CLASS_PREFIX + sc));
    const hidden = new Set(statusClasses);
    dropFromReveal((row) => hidden.has(row.dataset.verdictClass));
}

function summarizeEffectiveStatuses(lines) {
    let matchedLines = 0;
    let unknownLines = 0;

    lines.forEach((line) => {
        const status = line.dominant_status || '?';
        if (status === '?') {
            unknownLines += 1;
        } else {
            matchedLines += 1;
        }
    });

    return {
        total_lines: lines.length,
        matched_lines: matchedLines,
        unknown_lines: unknownLines,
    };
}

function attachLineKeys(lines) {
    const seenByLine = new Map();
    return lines.map((entry, index) => {
        const lineText = entry.line || '';
        const nextCount = (seenByLine.get(lineText) || 0) + 1;
        seenByLine.set(lineText, nextCount);

        const baseStatus = entry.dominant_status || '?';
        const baseReasons = Array.isArray(entry.reasons) ? [...entry.reasons] : [];

        return {
            ...entry,
            _lineKey: `${lineText}::${nextCount}`,
            _lineTextKey: lineText,
            // The block the line is in (payload format 5): the index of its
            // first line for lines of blocks of several lines, else null; and
            // a Spor block's parsed type.
            _index: index,
            _blockStart: Number.isInteger(entry.block_start) ? entry.block_start : null,
            _blockEntryType: entry.block_entry_type || '',
            _baseDominantStatus: baseStatus,
            _baseStatusCodes: entry.status_codes || baseStatus,
            _baseCssClass: entry.css_class || STATUS_CLASS_MAP[baseStatus] || 'status-unknown',
            _baseStatusLabel: entry.status_label || STATUS_LABEL_MAP[baseStatus] || 'unknown',
            _baseReasons: baseReasons,
            _basePaintBase: entry.paint_base || null,
            _baseHighlights: Array.isArray(entry.highlights) ? entry.highlights : [],
            _baseVerdictPriority: Number.isInteger(entry.verdict_priority) ? entry.verdict_priority : null,
            _baseFallbackOnly: Boolean(entry.fallback_only),
        };
    });
}

// True when the line's verdict is not shown as a whole-line colour: the deciding
// rules colour only a substring, a regex match or the file path (or nothing, for a filepath
// fallback). No full-line rule for that verdict exists yet, so picking the same
// status still has something to save.
function verdictIsPartiallyColored(entry) {
    const status = (entry && entry._baseDominantStatus) || '?';
    if (status === '?') {
        return false;
    }
    if (entry._baseFallbackOnly) {
        return true;
    }
    // The server says whether a deciding rule colours the whole line: an alert
    // or another rule may be painted over it.
    if (typeof entry.verdict_colors_line === 'boolean') {
        return !entry.verdict_colors_line;
    }
    const base = entry._basePaintBase;
    return !base || base.status !== status;
}

function pendingOverrideKeyForEntry(entry, fallbackIndex = 0) {
    if (entry && typeof entry._lineTextKey === 'string') {
        return entry._lineTextKey;
    }
    if (entry && typeof entry.line === 'string') {
        return entry.line;
    }
    return entry && entry._lineKey ? entry._lineKey : `line::${fallbackIndex}`;
}

// The analyzed-line indexes of the block line `index` is in (itself alone
// when it is a block of one line).
function blockIndexesFor(index) {
    const entry = analyzedLines[index];
    if (!entry || !Number.isInteger(entry._blockStart)) {
        return [index];
    }
    const start = entry._blockStart;
    const indexes = [];
    for (let i = start; i < analyzedLines.length && analyzedLines[i]._blockStart === start; i++) {
        indexes.push(i);
    }
    return indexes.length ? indexes : [index];
}

// The lines of the block line `index` is in, as the server's block rules see
// them (stripped, joined by "\n").
function blockTextFor(index) {
    return blockIndexesFor(index).map((i) => analyzedLines[i].line || '').join('\n');
}

// In a Spor log, a line of a block's parsed entry (the payload's
// block_entry_type: the item line and its detail lines, not a sub-line
// naming another file) is classified as its block: a status set on it
// becomes one rule for the block (a parsed block rule). The index of the
// block's first line, or null.
function sporBlockHead(index) {
    const entry = analyzedLines[index];
    if (!entry || currentLogType !== 'Spor' || !entry._blockEntryType) {
        return null;
    }
    return Number.isInteger(entry._blockStart) ? entry._blockStart : index;
}

// Where a status set on line `index` is kept: {key, entry, blockText}. A
// Spor block's lines share the change of its first line, with the block's
// text; any other line has its own (keyed by its text).
function pendingTargetForIndex(index) {
    const head = sporBlockHead(index);
    if (head === null) {
        const entry = analyzedLines[index];
        return { key: pendingOverrideKeyForEntry(entry, index), entry, blockText: null };
    }
    const entry = analyzedLines[head];
    return { key: pendingOverrideKeyForEntry(entry, head), entry, blockText: blockTextFor(head) };
}

// The pending change that sets `entry`'s status: its own, else (a line of a
// Spor block) the one of its block's first line, whose block rule will reach
// every line of the block.
function pendingChangeForEntry(entry) {
    const own = pendingStatusChanges.get(pendingOverrideKeyForEntry(entry));
    if (own) {
        return own;
    }
    if (entry && Number.isInteger(entry._blockStart) && entry._index !== entry._blockStart) {
        const head = analyzedLines[entry._blockStart];
        if (!head || !head._blockEntryType) {
            return null;
        }
        const change = pendingStatusChanges.get(pendingOverrideKeyForEntry(head));
        if (change && change.block_text) {
            return change;
        }
    }
    return null;
}

function applyPendingOverrides() {
    analyzedLines = analyzedLines.map((entry) => {
        const baseStatus = entry._baseDominantStatus || entry.dominant_status || '?';
        const baseReasons = Array.isArray(entry._baseReasons) ? [...entry._baseReasons] : [];
        const pending = pendingChangeForEntry(entry);

        if (!pending) {
            // An explicit per-line override wins over a queued token rule, so
            // token rules are only consulted when the line has none.
            const base = {
                ...entry,
                dominant_status: baseStatus,
                status_codes: entry._baseStatusCodes || baseStatus,
                css_class: entry._baseCssClass || STATUS_CLASS_MAP[baseStatus] || 'status-unknown',
                status_label: entry._baseStatusLabel || STATUS_LABEL_MAP[baseStatus] || 'unknown',
                reasons: baseReasons,
                matched: baseStatus !== '?',
                highlights: entry._baseHighlights || [],
                fallback_only: Boolean(entry._baseFallbackOnly),
            };

            const tokenEffect = tokenRuleEffectForEntry(entry);
            if (!tokenEffect) {
                return base;
            }
            // Partial paint only: the whole-line colour (css_class) stays as is.
            if (!tokenEffect.affectsVerdict) {
                return { ...base, highlights: tokenEffect.highlights };
            }
            const tokenStatus = tokenEffect.status;
            return {
                ...base,
                dominant_status: tokenStatus,
                status_codes: tokenStatus,
                status_label: STATUS_LABEL_MAP[tokenStatus] || 'unknown',
                reasons: [...baseReasons, `pending substring rule -> ${tokenStatus}`],
                matched: true,
                highlights: tokenEffect.highlights,
                fallback_only: false,
            };
        }

        const overrideStatus = pending.new_status;
        return {
            ...entry,
            dominant_status: overrideStatus,
            status_codes: overrideStatus,
            css_class: STATUS_CLASS_MAP[overrideStatus] || 'status-unknown',
            status_label: STATUS_LABEL_MAP[overrideStatus] || 'unknown',
            reasons: [...baseReasons, `manual override: ${pending.original_status} -> ${pending.new_status}`],
            matched: overrideStatus !== '?',
            // The rule saved for it matches the whole line at a high priority, so
            // it will paint over everything.
            highlights: [],
            fallback_only: false,
        };
    });
    recomputeDateClusters();
}

function getPendingStatusChangesPayload() {
    return [...pendingStatusChanges.values(), ...pendingTokenRules.values()]
        .sort((left, right) => left.order - right.order)
        .map((change) => {
            const payload = {
                id: change.id,
                line: change.line,
                original_status: change.original_status,
                new_status: change.new_status,
                order: change.order,
            };
            // A Spor block's change: the block it was set on (a parsed block rule).
            if (change.block_text) {
                payload.block_text = change.block_text;
            }

            const changeId = String(change.id);
            if (ruleDescriptionOverrides.has(changeId)) {
                payload.description = ruleDescriptionOverrides.get(changeId);
            }
            if (ruleTagOverrides.has(changeId)) {
                payload.tag_ids = ruleTagOverrides.get(changeId).map((tag) => tag.id);
            }
            // An empty pick is never sent: it would make the server drop the change.
            const logTypes = ruleLogTypeOverrides.get(changeId);
            if (logTypes !== undefined && !(Array.isArray(logTypes) && logTypes.length === 0)) {
                payload.log_types = logTypes;
            }

            return payload;
        });
}

// Python's str.splitlines() boundaries -- the analyzer splits the log with it.
const SPLITLINES_BOUNDARY = new RegExp(
    '\\r\\n|[\\n\\r\\x0b\\x0c\\x1c\\x1d\\x1e\\x85' + String.fromCharCode(0x2028, 0x2029) + ']'
);
let rawLineLayoutMemo = null;
const INDENT_TAB_WIDTH = 4;

// The analyzer drops blank lines and strips every line, so its entries carry
// neither line positions nor indentation. Rebuild both from the raw log:
// gaps[k] is the number of blank lines just before entry k (none before the
// first entry, trailing ones are dropped), indents[k] the width of entry k's
// leading whitespace (a tab counts as INDENT_TAB_WIDTH). Display only: rules
// keep matching the stripped line. Each non-blank raw line must match its
// entry's text; on any mismatch (e.g. the textarea no longer holds the
// analysed text) this returns null and the view shows the lines as before.
function computeRawLineLayout(rawText, entries) {
    if (!rawText || !Array.isArray(entries) || !entries.length) {
        return null;
    }
    if (rawLineLayoutMemo && rawLineLayoutMemo.text === rawText && rawLineLayoutMemo.entries === entries) {
        return rawLineLayoutMemo.layout;
    }
    const gaps = new Array(entries.length).fill(0);
    const indents = new Array(entries.length).fill(0);
    let index = 0;
    let gap = 0;
    let ok = true;
    for (const piece of rawText.split(SPLITLINES_BOUNDARY)) {
        const text = piece.trim();
        if (!text) {
            gap += 1;
            continue;
        }
        if (index >= entries.length || !entries[index] || entries[index].line !== text) {
            ok = false;
            break;
        }
        gaps[index] = index === 0 ? 0 : gap;
        gap = 0;
        const leading = piece.slice(0, piece.length - piece.trimStart().length);
        let width = 0;
        for (const char of leading) width += char === '\t' ? INDENT_TAB_WIDTH : 1;
        indents[index] = width;
        index += 1;
    }
    const layout = ok && index === entries.length ? { gaps, indents } : null;
    rawLineLayoutMemo = { text: rawText, entries, layout };
    return layout;
}

function computeBlankLineGaps(rawText, entries) {
    const layout = computeRawLineLayout(rawText, entries);
    return layout ? layout.gaps : null;
}

function computeLineIndents(rawText, entries) {
    const layout = computeRawLineLayout(rawText, entries);
    return layout ? layout.indents : null;
}

// The analysis payload as JSON, '' when it cannot be serialized.
function analysisPayloadText(payload) {
    try {
        return JSON.stringify(payload);
    } catch (error) {
        return '';
    }
}

// True when `payload` is the analysis the shown lines were drawn from.
function analysisPayloadIsShown(payload) {
    const text = analysisPayloadText(payload);
    return Boolean(text) && text === appliedAnalysisText && analyzedLines.length > 0;
}

function applyAnalysisPayload(payload, options = {}) {
    appliedAnalysisText = analysisPayloadText(payload) || null;
    currentLogType = typeof payload.log_type === 'string' ? payload.log_type : '';
    const nextLines = Array.isArray(payload.lines) ? payload.lines : [];
    const shouldResetCopied = Boolean(options.resetCopied);
    const preservePendingChanges = Boolean(options.preservePendingChanges);
    const keyedLines = attachLineKeys(nextLines);

    if (shouldResetCopied) {
        copiedLineIndexes = new Set();
        if (!preservePendingChanges) {
            pendingStatusChanges.clear();
            pendingTokenRules.clear();
            pendingChangeSequence = 0;
            ruleDescriptionOverrides.clear();
            ruleTagOverrides.clear();
            ruleLogTypeOverrides.clear();
            removedRuleCandidateIds.clear();
            expandedRuleCandidateId = null;
        }
    } else if (nextLines.length !== analyzedLines.length) {
        copiedLineIndexes = new Set();
        if (!preservePendingChanges) {
            pendingStatusChanges.clear();
            pendingTokenRules.clear();
            pendingChangeSequence = 0;
            ruleDescriptionOverrides.clear();
            ruleTagOverrides.clear();
            ruleLogTypeOverrides.clear();
            removedRuleCandidateIds.clear();
            expandedRuleCandidateId = null;
        }
    } else {
        copiedLineIndexes = new Set(
            [...copiedLineIndexes].filter((index) => index >= 0 && index < nextLines.length)
        );
    }

    analyzedLines = keyedLines;
    if (preservePendingChanges) {
        normalizePendingChangesForCurrentLines();
    }
    applyPendingOverrides();
    renderWarnings(payload.warnings || []);
    if (typeof updateSpeechSuggestionsFromAnalysis === 'function') {
        updateSpeechSuggestionsFromAnalysis(payload);
    }
    updateSummary(summarizeEffectiveStatuses(analyzedLines), analyzedLines.length);
    closeStatusPicker();
    renderLogLines();
}

function setRuleSubmitTarget(nextTarget) {
    if (nextTarget !== RULE_SUBMIT_TARGET_RESCAN) {
        ruleSubmitTarget = RULE_SUBMIT_TARGET_CREATE_FIXLIST;
        return;
    }
    ruleSubmitTarget = RULE_SUBMIT_TARGET_RESCAN;
}

function clearPendingAnalyzerChanges() {
    pendingStatusChanges.clear();
    pendingTokenRules.clear();
    pendingChangeSequence = 0;
    ruleDescriptionOverrides.clear();
    ruleTagOverrides.clear();
    removedRuleCandidateIds.clear();
    expandedRuleCandidateId = null;
    updateSaveChangesButtonState();
    // These changes are now real rules, so the draft must stop offering them back.
    if (typeof flushDraftSave === 'function') {
        flushDraftSave();
    }
}