// Shows the example label edge to edge inside each iframe: drops the label
// page's margin, padding, gray background and the label's drop shadow.
function fitLabel(frame) {
  const doc = frame.contentDocument;
  if (!doc || !doc.querySelector(".nutrition-label")) return;
  for (const el of [doc.documentElement, doc.body]) {
    el.style.setProperty("margin", "0", "important");
    el.style.setProperty("padding", "0", "important");
    el.style.setProperty("background", "#ffffff", "important");
  }
  doc.body.style.setProperty("display", "block", "important");
  doc.querySelector(".nutrition-label").style.setProperty("box-shadow", "none", "important");
}

for (const frame of document.querySelectorAll("iframe")) {
  frame.addEventListener("load", () => fitLabel(frame));
  fitLabel(frame);
}
