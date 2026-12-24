// The rules page's search bar and filter dropdowns.
//
// Changing a dropdown opens the filtered list with what the search bar holds
// now, so text typed but not yet searched for is kept (and searched).
// Coming Back to a list, or reloading it, shows the filters of that list: the
// browser may bring back values entered for a later search, and the next
// filter change would use them.
(function () {
    'use strict';

    const SEARCH_FIELDS = ['q', 'search_mode', 'created_from', 'created_to'];

    // `url` with the search bar's current values.
    function withSearchFields(url, form) {
        const result = new URL(url);
        SEARCH_FIELDS.forEach((name) => {
            const value = form.elements[name].value;
            if (value && !(name === 'search_mode' && value === 'text')) {
                result.searchParams.set(name, value);
            } else {
                result.searchParams.delete(name);
            }
        });
        return result;
    }

    // `url` with one filter changed, on the first page of the new list.
    function withFilter(url, param, value) {
        const result = new URL(url);
        if (value) {
            result.searchParams.set(param, value);
        } else {
            result.searchParams.delete(param);
        }
        result.searchParams.delete('page');
        return result;
    }

    // Set the form and the selects outside it to the values the page was served with.
    function resetFilters(form, selects) {
        form.reset();
        selects.forEach((select) => {
            const served = [...select.options].findIndex((option) => option.defaultSelected);
            select.selectedIndex = Math.max(served, 0);
        });
        // Its listener sets the placeholder.
        form.elements.search_mode.dispatchEvent(new Event('change'));
    }

    // Whether the browser may have brought back old field values.
    function mayRestoreFields(persisted, navigationType) {
        return persisted || navigationType === 'back_forward' || navigationType === 'reload';
    }

    window.RuleFilters = { withSearchFields, withFilter, resetFilters, mayRestoreFields };
})();
