/* ═══════════════════════════════════════════════════════════
   SCAM DETECTOR — global JS helpers
   ═══════════════════════════════════════════════════════════ */

"use strict";

/* ── Safe text setter (never use innerHTML for user data) ─── */
function safeText(el, value) {
  if (el) el.textContent = value == null ? "" : String(value);
}

/* ── Level → CSS class mapping ───────────────────────────── */
function levelBadgeClass(level) {
  return "badge badge-" + (level || "LOW");
}

function barClass(level) {
  return "bar-fill bar-" + (level || "LOW");
}

/* ── Build a level badge element ─────────────────────────── */
function makeBadge(level) {
  const span = document.createElement("span");
  span.className = levelBadgeClass(level);
  span.textContent = level || "—";
  return span;
}

/* ── Dashboard Chart.js doughnut ────────────────────────── */
function initDashboardChart(canvasId, byLevel) {
  const canvas = document.getElementById(canvasId);
  if (!canvas || typeof Chart === "undefined") return;

  const labels = ["LOW", "MEDIUM", "HIGH", "CRITICAL"];
  const colors = ["#00ff46", "#ffdd00", "#ff8800", "#ff3333"];
  const data   = labels.map(l => byLevel[l] || 0);

  new Chart(canvas, {
    type: "doughnut",
    data: {
      labels,
      datasets: [{
        data,
        backgroundColor: colors.map(c => c + "55"),
        borderColor:     colors,
        borderWidth: 2,
      }]
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: {
        legend: {
          labels: {
            color: "#c8ffc8",
            font: { family: "Courier New, monospace", size: 12 }
          }
        },
        tooltip: {
          callbacks: {
            label: ctx => ` ${ctx.label}: ${ctx.parsed}`
          }
        }
      },
      cutout: "60%"
    }
  });
}

/* ── Analyze page: load sample message ───────────────────── */
function loadSample(text) {
  const ta = document.getElementById("messageInput");
  if (ta) ta.value = text;
}

/* ── Awareness quiz ──────────────────────────────────────── */
function quizAnswer(btn, isCorrect, explanation) {
  // Disable all buttons in this quiz card
  const card = btn.closest(".quiz-card");
  card.querySelectorAll(".quiz-opt").forEach(b => {
    b.disabled = true;
    b.style.cursor = "default";
  });
  btn.classList.add(isCorrect ? "correct" : "wrong");

  const expEl = card.querySelector(".quiz-explain");
  if (expEl) {
    expEl.textContent = (isCorrect ? "✓ Correct — " : "✗ Wrong — ") + explanation;
    expEl.style.display = "block";
    expEl.style.color = isCorrect ? "var(--green)" : "var(--red)";
    expEl.style.borderLeftColor = isCorrect ? "var(--green)" : "var(--red)";
  }
}

/* ── History page: confirm delete ────────────────────────── */
function confirmDelete(form) {
  if (window.confirm("Delete this record permanently?")) {
    form.submit();
  }
}

/* ── Auto-dismiss flash messages after 5 s ───────────────── */
document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll(".flash").forEach(el => {
    setTimeout(() => {
      el.style.transition = "opacity .5s";
      el.style.opacity = "0";
      setTimeout(() => el.remove(), 500);
    }, 5000);
  });
});
