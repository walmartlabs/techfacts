// Shows the top of the home page as a link preview: drops the navigation, the
// release pill, the buttons, the standards chips and the label caption, and
// keeps the headline, the lead and the example label.
function trimHome(frame) {
  const doc = frame.contentDocument;
  if (!doc || !doc.querySelector(".hero")) return;
  const style = doc.createElement("style");
  style.textContent = `
    .skip-link, .site-nav, .hero-pill, .hero-actions, .hero-standards,
    .label-card-chrome, .label-caption { display: none !important; }
    html { scroll-behavior: auto !important; }
  `;
  doc.head.appendChild(style);
}

for (const frame of document.querySelectorAll("iframe")) {
  frame.addEventListener("load", () => trimHome(frame));
  trimHome(frame);
}
