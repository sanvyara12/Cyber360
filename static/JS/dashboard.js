document.addEventListener("DOMContentLoaded", () => {
  // Animated KPI number counters
  document.querySelectorAll("[data-count]").forEach((el) => {
    const target = Number(el.dataset.count || 0);
    if (target === 0) return;
    let current = 0;
    const step = Math.max(1, Math.ceil(target / 25));
    const timer = setInterval(() => {
      current += step;
      if (current >= target) {
        el.textContent = target;
        clearInterval(timer);
      } else {
        el.textContent = current;
      }
    }, 22);
  });

  // Chart.js Severity Doughnut
  const ctx = document.getElementById("severityChart");
  if (ctx && typeof Chart !== "undefined") {
    const high = Number(ctx.dataset.high || 0);
    const medium = Number(ctx.dataset.medium || 0);
    const low = Number(ctx.dataset.low || 0);

    new Chart(ctx, {
      type: "doughnut",
      data: {
        labels: ["High", "Medium", "Low"],
        datasets: [{
          data: [high, medium, low],
          backgroundColor: ["#ef4444", "#f59e0b", "#10b981"],
          borderWidth: 0,
          hoverOffset: 8
        }]
      },
      options: {
        animation: { animateRotate: true, animateScale: true, duration: 900 },
        plugins: { legend: { labels: { color: "#f3f4f6" } } }
      }
    });
  }
});
