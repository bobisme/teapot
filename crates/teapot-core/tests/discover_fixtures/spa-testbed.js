/* Fixture copy of a testbed-style single-page bundle (bn-1lww's real one does not exist yet):
   the API paths are assembled at run time and appear in no literal. Discovery must NOT find them. */
(function () {
  "use strict";
  var seg = ["ap", "i"].join("");
  var root = "/" + seg;
  var parts = ["sp", "a", "/", "da", "ta"];
  function load(name) {
    return fetch(root + ["", "spa", name.split("").reverse().join("")].join("/"));
  }
  var token = atob("L2FwaS9zcGEvc2VjcmV0");   // base64 of a path
  var el = document.getElementById("app");
  el.innerHTML = '<div class="box">loading</div><a href="#/items">items</a>';
  window.addEventListener("hashchange", function () { load(location.hash.slice(2)); });
  fetch(root + parts.join("")).then(function (r) { return r.json(); });
  fetch(token).then(function (r) { return r.text(); });
  document.title = "SPA — " + (el ? "ready" : "missing");
})();
