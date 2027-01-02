"use strict";
{
  const meter = document.querySelector("[data-reading-progress]");
  const track = document.querySelector("[data-track]");
  let frame = 0;
  let prev = -1;
  const update = () => {
    frame = 0;
    const r = document.documentElement.scrollHeight - innerHeight;
    const p = Math.round((r > 0 ? Math.min(1, Math.max(0, scrollY / r)) : 1) * 100);
    if (p === prev) return;
    prev = p;
    track.style.setProperty("--remaining", (100 - p) + "%");
    meter.setAttribute("aria-valuenow", String(p));
  };
  const schedule = () => {
    if (!frame) frame = requestAnimationFrame(update);
  };
  update();
  addEventListener("scroll", schedule, { passive: true });
  addEventListener("resize", schedule);
  document.fonts?.ready.then(schedule);
}
{
  const box = document.createElement("dialog");
  box.className = "zoom";
  box.setAttribute("aria-label", "Screenshot at full size");
  document.body.append(box);
  const open = (i) => {
    const c = new Image();
    c.src = i.currentSrc || i.src;
    c.alt = i.alt;
    c.style.width = Math.max(Math.min(i.naturalWidth, innerWidth * 0.98), Math.min(i.naturalWidth, 1100)) + "px";
    box.replaceChildren(c);
    box.showModal();
  };
  box.addEventListener("click", () => box.close());
  for (const i of document.querySelectorAll(".shot:not(.wide) img")) {
    i.tabIndex = 0;
    i.setAttribute("role", "button");
    i.addEventListener("click", () => open(i));
    i.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        open(i);
      }
    });
  }
}
