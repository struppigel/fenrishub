// Persists checkbox selections in sessionStorage so they survive pagination
// and filter changes across the same listing. Used by the dashboard,
// uploaded_logs and rules pages; each listing creates its own manager instance.
(function () {
    function createSelectionManager(config) {
        const storageKey = config.storageKey;
        const formId = config.formId;
        const checkboxClass = config.checkboxClass;
        const inputName = config.inputName;
        const indicatorId = config.indicatorId || 'selectionIndicator';
        const countId = config.countId || 'selectionCount';
        const checkboxSelector = 'input.' + checkboxClass + '[name="' + inputName + '"]';

        function getStored() {
            try {
                const raw = sessionStorage.getItem(storageKey);
                if (!raw) return new Set();
                return new Set(JSON.parse(raw));
            } catch (e) {
                return new Set();
            }
        }

        function setStored(set) {
            try {
                sessionStorage.setItem(storageKey, JSON.stringify([...set]));
            } catch (e) { /* quota or disabled storage */ }
        }

        function clearStored() {
            try {
                sessionStorage.removeItem(storageKey);
            } catch (e) { /* quota or disabled storage */ }
        }

        function updateIndicator(count) {
            const indicator = document.getElementById(indicatorId);
            const countEl = document.getElementById(countId);
            if (!indicator || !countEl) return;
            countEl.textContent = count;
            indicator.hidden = count === 0;
        }

        /* Show the stored selection: the page's checkboxes and the count. */
        function syncToForm() {
            const stored = getStored();
            document.querySelectorAll(checkboxSelector).forEach(cb => {
                cb.checked = stored.has(cb.value);
            });
            updateIndicator(stored.size);
        }

        /* The form is being sent: add the selected ids that have no checkbox
         * on this page, then forget the selection. Not kept as hidden inputs:
         * thousands of them make every click take seconds. */
        function addSelectionTo(formData) {
            const visibleIds = new Set();
            document.querySelectorAll(checkboxSelector).forEach(cb => visibleIds.add(cb.value));
            getStored().forEach(id => {
                if (!visibleIds.has(id)) formData.append(inputName, id);
            });
            clearStored();
        }

        function bindCheckboxes() {
            document.querySelectorAll(checkboxSelector).forEach(cb => {
                if (cb.dataset.selectionBound === '1') return;
                cb.dataset.selectionBound = '1';
                cb.addEventListener('change', () => {
                    const stored = getStored();
                    if (cb.checked) {
                        stored.add(cb.value);
                    } else {
                        stored.delete(cb.value);
                    }
                    setStored(stored);
                    syncToForm();
                });
            });
        }

        function seedFromPreChecked() {
            // If the user clicked a checkbox before DOMContentLoaded fired, the
            // change listener wasn't attached yet so the click never reached
            // sessionStorage. Pick up that pre-checked state.
            const stored = getStored();
            let changed = false;
            document.querySelectorAll(checkboxSelector).forEach(cb => {
                if (cb.checked && !stored.has(cb.value)) {
                    stored.add(cb.value);
                    changed = true;
                }
            });
            if (changed) setStored(stored);
        }

        function init() {
            seedFromPreChecked();
            syncToForm();
            bindCheckboxes();

            const form = document.getElementById(formId);
            if (form) {
                form.addEventListener('formdata', event => addSelectionTo(event.formData));
            }

            const clearLink = document.getElementById('clearSelectionLink');
            if (clearLink) {
                clearLink.addEventListener('click', (event) => {
                    event.preventDefault();
                    clearStored();
                    syncToForm();
                });
            }
        }

        /* Select `ids` too, whether or not their checkboxes are on this page. */
        function addAll(ids) {
            const stored = getStored();
            ids.forEach(id => stored.add(id));
            setStored(stored);
            syncToForm();
        }

        /* For a bulk-action button: refuse with `emptyMessage` while nothing is
         * selected, else ask `question` ("{n}" becomes the count; null: just go). */
        function confirmAction(emptyMessage, question = null) {
            const count = getStored().size;
            if (count === 0) {
                alert(emptyMessage);
                return false;
            }
            return question === null ? true : confirm(question.replace('{n}', count));
        }

        return {
            addAll,
            confirmAction,
            getStored,
            setStored,
            clearStored,
            syncToForm,
            bindCheckboxes,
            seedFromPreChecked,
            updateIndicator,
            init,
        };
    }

    window.createSelectionManager = createSelectionManager;
})();
