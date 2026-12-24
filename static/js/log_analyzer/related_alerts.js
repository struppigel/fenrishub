// Alerts of related logs (fixlist/related_alerts.py), shown after the open
// log's own alerts in the same boxes (analysis.js buildWarningElement), each
// naming the log it comes from. Alerts the open log already has are left out.
//
// Everything is optional: on any error or for guests the alert area only
// shows the open log's own alerts.

const RELATED_ALERTS_URL = analyzerConfig.relatedAlertsUrl || '';
// Waits before asking again while a related log is still being analyzed.
const RELATED_ALERTS_RETRY_MS = [3000, 6000, 12000];

let relatedAlerts = [];
let relatedAlertsUploadId = '';
// Only the newest request may answer.
let relatedAlertsRequest = 0;
let relatedAlertsTimer = null;

function relatedAlertKey(alert) {
    // "Incomplete logs" reads the same for every log but is about one file.
    const source = alert.code === 'incomplete_logs' ? alert.sources[0].upload_id : '';
    return JSON.stringify([alert.title, alert.message, source]);
}

function isValidRelatedAlert(alert) {
    return Boolean(alert) && typeof alert === 'object'
        && typeof alert.title === 'string' && typeof alert.message === 'string'
        && Array.isArray(alert.sources) && alert.sources.length > 0
        && alert.sources.every((source) => source && typeof source.upload_id === 'string');
}

// Whether the open log shows the same alert itself.
function isOwnAlert(alert) {
    return alert.code !== 'incomplete_logs' && ownAnalysisWarnings.some(
        (own) => (own.title || '') === alert.title && (own.message || '') === alert.message,
    );
}

function relatedAlertElements() {
    return getAnalysisWarningElements().filter((element) => element.dataset.relatedAlert);
}

// Which related alerts are hidden now, so drawing them again keeps closed ones closed.
function relatedAlertHiddenStates() {
    return new Map(relatedAlertElements().map((element) => [element.dataset.relatedAlert, element.hidden]));
}

function renderRelatedAlerts(hiddenStates = relatedAlertHiddenStates()) {
    const container = document.getElementById('analysisWarnings');
    if (!container) return;
    relatedAlertElements().forEach((element) => element.remove());
    relatedAlerts.filter((alert) => !isOwnAlert(alert)).forEach((alert) => {
        const element = buildWarningElement(alert);
        const key = relatedAlertKey(alert);
        element.dataset.relatedAlert = key;
        if (hiddenStates.has(key)) element.hidden = hiddenStates.get(key);
        container.appendChild(element);
    });
    applyAnalysisWarningsVisibility();
}

function setRelatedAlerts(alerts) {
    if (JSON.stringify(alerts) === JSON.stringify(relatedAlerts)) return;
    relatedAlerts = alerts;
    renderRelatedAlerts();
}

// Fetch the related logs' alerts for the loaded upload ('' for pasted text).
async function refreshRelatedAlerts(uploadId, attempt = 0) {
    const id = String(uploadId || '').trim();
    clearTimeout(relatedAlertsTimer);
    relatedAlertsRequest += 1;
    const request = relatedAlertsRequest;
    if (id !== relatedAlertsUploadId) {
        relatedAlertsUploadId = id;
        setRelatedAlerts([]);
    }
    if (!id || !RELATED_ALERTS_URL) return;
    let body = null;
    try {
        const url = `${RELATED_ALERTS_URL}?upload_id=${encodeURIComponent(id)}`;
        const response = await fetch(url, { credentials: 'same-origin', headers: { Accept: 'application/json' } });
        if (!response.ok) return;
        body = await response.json();
    } catch (error) {
        return;
    }
    if (!body || typeof body !== 'object' || request !== relatedAlertsRequest) return;
    setRelatedAlerts(Array.isArray(body.alerts) ? body.alerts.filter(isValidRelatedAlert) : []);
    if (body.pending && attempt < RELATED_ALERTS_RETRY_MS.length) {
        relatedAlertsTimer = setTimeout(
            () => refreshRelatedAlerts(id, attempt + 1), RELATED_ALERTS_RETRY_MS[attempt],
        );
    }
}
