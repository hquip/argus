(function () {
  var theme = "light";
  try {
    if (localStorage.getItem("argus-theme") === "dark") theme = "dark";
  } catch (e) {}
  document.documentElement.dataset.theme = theme;
})();
