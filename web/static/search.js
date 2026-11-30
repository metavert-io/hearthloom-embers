// Filters the gallery as you type. Without this script the page lists
// every ember, so nothing depends on it.
(function () {
  "use strict";
  var form = document.getElementById("search");
  var input = document.getElementById("q");
  var list = document.getElementById("embers");
  var count = document.getElementById("count");
  var none = document.getElementById("no-match");
  if (!form || !input || !list) return;
  var items = Array.prototype.slice.call(list.querySelectorAll("[data-search]"));
  form.hidden = false;

  function apply() {
    var words = input.value.toLowerCase().split(/\s+/).filter(Boolean);
    var shown = 0;
    items.forEach(function (item) {
      var text = item.getAttribute("data-search") || "";
      var match = words.every(function (w) { return text.indexOf(w) !== -1; });
      item.hidden = !match;
      if (match) shown++;
    });
    if (none) none.hidden = shown !== 0;
    if (count) {
      var noun = items.length === 1 ? "ember" : "embers";
      count.textContent = words.length ? shown + " of " + items.length + " " + noun : items.length + " " + noun;
    }
  }

  var q = new URLSearchParams(window.location.search).get("q");
  if (q) input.value = q;
  input.addEventListener("input", apply);
  form.addEventListener("submit", function (e) { e.preventDefault(); apply(); });
  apply();
})();
