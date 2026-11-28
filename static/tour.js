/* ============================================================================
   Sahaayak — Interactive Spotlight Guided Tour (Swiggy / Uber / Instamart UX)
   Highlights each live button & feature inside the authenticated portal.
   ============================================================================ */
(function () {
  let activeSteps = [];
  let currentIdx = 0;
  let storageKey = "";
  let ringEl = null;
  let popEl = null;
  let fallbackBackdrop = null;

  function cleanup() {
    if (ringEl) { ringEl.remove(); ringEl = null; }
    if (popEl) { popEl.remove(); popEl = null; }
    if (fallbackBackdrop) { fallbackBackdrop.remove(); fallbackBackdrop = null; }
    window.removeEventListener("resize", positionStep);
    window.removeEventListener("scroll", positionStep, true);
  }

  function finishTour() {
    if (storageKey) localStorage.setItem(storageKey, "done");
    cleanup();
  }

  function ensureElements() {
    if (!ringEl) {
      ringEl = document.createElement("div");
      ringEl.className = "tour-highlight-ring";
      document.body.appendChild(ringEl);
    }
    if (!popEl) {
      popEl = document.createElement("div");
      popEl.className = "tour-popover";
      popEl.setAttribute("role", "dialog");
      popEl.setAttribute("aria-live", "polite");
      document.body.appendChild(popEl);
    }
  }

  function positionStep() {
    const step = activeSteps[currentIdx];
    if (!step || !popEl || !ringEl) return;

    const target = step.selector ? document.querySelector(step.selector) : null;
    if (target && target.offsetParent !== null) {
      if (fallbackBackdrop) { fallbackBackdrop.remove(); fallbackBackdrop = null; }
      const rect = target.getBoundingClientRect();
      const pad = 6;
      ringEl.style.display = "block";
      ringEl.style.top = Math.max(4, rect.top - pad) + "px";
      ringEl.style.left = Math.max(4, rect.left - pad) + "px";
      ringEl.style.width = Math.min(window.innerWidth - 8, rect.width + pad * 2) + "px";
      ringEl.style.height = (rect.height + pad * 2) + "px";

      const popW = Math.min(370, window.innerWidth - 24);
      const popH = popEl.offsetHeight || 200;
      let top = rect.bottom + 14;
      if (top + popH > window.innerHeight - 12) {
        top = Math.max(12, rect.top - popH - 14);
      }
      let left = Math.min(Math.max(12, rect.left), window.innerWidth - popW - 12);
      popEl.style.top = top + "px";
      popEl.style.left = left + "px";
    } else {
      // Centered welcome card when no specific selector is targeted
      ringEl.style.display = "none";
      if (!fallbackBackdrop) {
        fallbackBackdrop = document.createElement("div");
        fallbackBackdrop.className = "tour-overlay";
        document.body.appendChild(fallbackBackdrop);
      }
      const popW = Math.min(370, window.innerWidth - 24);
      popEl.style.top = Math.max(24, (window.innerHeight - 230) / 2) + "px";
      popEl.style.left = Math.max(12, (window.innerWidth - popW) / 2) + "px";
    }
  }

  function renderStep() {
    const step = activeSteps[currentIdx];
    if (!step) { finishTour(); return; }
    if (typeof step.beforeShow === "function") {
      try { step.beforeShow(); } catch (_) {}
    }

    ensureElements();
    const isFirst = currentIdx === 0;
    const isLast = currentIdx === activeSteps.length - 1;

    popEl.innerHTML = `
      <span class="tour-step-pill">✨ Guided Tour · Step ${currentIdx + 1} of ${activeSteps.length}</span>
      <h3>${step.title}</h3>
      <p>${step.text}</p>
      <div class="tour-actions">
        <button class="btn btn-sm" id="tourSkipBtn">Skip</button>
        <div style="display:flex; gap:6px;">
          ${!isFirst ? `<button class="btn btn-sm" id="tourPrevBtn">← Back</button>` : ""}
          <button class="btn btn-sm btn-primary" id="tourNextBtn">${isLast ? "✓ Got it!" : "Next →"}</button>
        </div>
      </div>
    `;

    document.getElementById("tourSkipBtn").onclick = finishTour;
    const prevBtn = document.getElementById("tourPrevBtn");
    if (prevBtn) prevBtn.onclick = () => { currentIdx--; renderStep(); };
    document.getElementById("tourNextBtn").onclick = () => {
      if (isLast) finishTour();
      else { currentIdx++; renderStep(); }
    };

    setTimeout(() => {
      const target = step.selector ? document.querySelector(step.selector) : null;
      if (target) target.scrollIntoView({ behavior: "smooth", block: "center" });
      setTimeout(positionStep, 180);
    }, 60);
  }

  window.SahaayakTour = {
    start(portalKey, steps, force = false) {
      storageKey = `sahaayak_tour_seen_${portalKey}`;
      if (!force && localStorage.getItem(storageKey) === "done") return;
      cleanup();
      activeSteps = steps || [];
      currentIdx = 0;
      window.addEventListener("resize", positionStep);
      window.addEventListener("scroll", positionStep, true);
      renderStep();
    },
    stop: cleanup,
  };
})();
