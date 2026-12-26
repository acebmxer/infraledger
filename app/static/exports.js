/* Keeps the list of files on the Export page up to date while one is being made. The rest of
   the page stays, so what is filled in there is not lost. Used by export.html. */
"use strict";

(() => {
  const EVERY = 3000;

  const look = async () => {
    const list = document.getElementById("files");
    if (list?.dataset.busy !== "yes") return;
    try {
      const answer = await fetch("/export/files", { redirect: "error" });
      if (answer.ok) {
        const page = new DOMParser().parseFromString(await answer.text(), "text/html");
        const now = page.getElementById("files");
        // Not while someone is about to press a button in it.
        if (now && now.textContent !== list.textContent) list.replaceWith(now);
      }
    } catch {
      // Signed out, or InfraLedger does not answer. The next look may work.
    }
    setTimeout(look, EVERY);
  };

  setTimeout(look, EVERY);
})();
