/* Fills in the time zone of this browser, where nobody chose one yet. Used by setup.html and
   timezone.html, which only load it then. */
"use strict";

(() => {
  const list = document.getElementById("timezone");
  const here = Intl.DateTimeFormat().resolvedOptions().timeZone;
  if (!here || here === list.value) return;
  if (![...list.options].some((one) => one.value === here)) return;
  list.value = here;
  document.getElementById("timezone-filled").hidden = false;
})();
