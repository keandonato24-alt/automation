/* Builder only: requires a login (once login is configured) and shows who is signed in. */
(function () {
  var auth = window.TrigvoAuth;
  if (!auth || !auth.configured()) return;
  document.documentElement.style.visibility = "hidden";
  auth.requireLogin().then(function (s) {
    if (!s) return;
    document.documentElement.style.visibility = "";
    var bar = document.createElement("div");
    bar.setAttribute("style", "position:fixed;left:16px;bottom:16px;z-index:50;display:flex;align-items:center;gap:10px;padding:6px 6px 6px 16px;border:2px solid #151210;border-radius:999px;background:#FFFFFF;font:500 14px 'Plus Jakarta Sans',system-ui,sans-serif;color:#151210;box-shadow:4px 4px 0 #151210");
    var who = document.createElement("span");
    who.textContent = s.email || "Signed in";
    var out = document.createElement("button");
    out.type = "button"; out.textContent = "Log out";
    out.setAttribute("style", "min-height:36px;padding:0 14px;border:0;border-radius:999px;background:#151210;color:#FAFAF7;font:600 14px 'Plus Jakarta Sans',system-ui,sans-serif;cursor:pointer");
    out.addEventListener("click", function () {
      out.disabled = true;
      auth.logOut().then(function () { location.href = "index.html"; });
    });
    bar.appendChild(who); bar.appendChild(out);
    document.body.appendChild(bar);
  });
})();
