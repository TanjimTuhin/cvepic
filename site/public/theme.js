// Runs in <head> before the page draws, so a saved light theme shows without a
// flash. External file (not inline) because the CSP forbids inline scripts.
// Key and values must match site/src/lib/theme.ts.
(function () {
  var theme = "dark";
  try {
    if (window.localStorage.getItem("cvepic-theme") === "light") theme = "light";
  } catch {
    // Storage blocked: keep the dark default.
  }
  document.documentElement.setAttribute("data-theme", theme);
})();
