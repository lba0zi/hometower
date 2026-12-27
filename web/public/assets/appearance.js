// Same-origin, parser blocking. Set the canvas before the first paint.
try {
  if (localStorage.getItem("hometower.console.theme") === "light") {
    document.documentElement.dataset.day = "";
    document.querySelector('meta[name="color-scheme"]').content = "light";
  }
} catch { /* Use the default night palette. */ }
