/* Saves and loads the signed-in user's workflows through the Trigvo workflows API (AWS Lambda). */
(function () {
  var cfg = window.TRIGVO_CONFIG || {};
  var base = String(cfg.apiUrl || "").replace(/\/+$/, "");

  function ready() {
    return !!(window.TrigvoAuth && window.TrigvoAuth.configured() && /^https:\/\/[a-z0-9.-]+(\/[^\s]*)?$/.test(base));
  }

  function request(method, path, body) {
    return window.TrigvoAuth.session().then(function (s) {
      if (!s || !s.idToken) { var e = new Error("Please log in again."); e.status = 401; throw e; }
      var headers = { Authorization: "Bearer " + s.idToken };
      if (body !== undefined) headers["Content-Type"] = "application/json";
      return fetch(base + path, { method: method, headers: headers, body: body === undefined ? undefined : JSON.stringify(body) });
    }).then(function (res) {
      return res.text().then(function (text) {
        var data = {}; try { data = text ? JSON.parse(text) : {}; } catch (err) { data = {}; }
        if (res.ok) return data;
        var e = new Error(data.error || "Request failed (" + res.status + ")"); e.status = res.status; throw e;
      });
    });
  }

  window.TrigvoStore = {
    ready: ready,
    list: function () { return request("GET", "/workflows").then(function (d) { return d.workflows || []; }); },
    /* Resolves to the saved workflow, or null when nothing is saved yet. */
    load: function (id) {
      return request("GET", "/workflows/" + encodeURIComponent(id)).then(null, function (e) { if (e.status === 404) return null; throw e; });
    },
    save: function (id, workflow) { return request("PUT", "/workflows/" + encodeURIComponent(id), workflow); },
    remove: function (id) { return request("DELETE", "/workflows/" + encodeURIComponent(id)); },
    /* Creates the workflow's private webhook link (or returns the one it already has). */
    hook: function (id) { return request("POST", "/workflows/" + encodeURIComponent(id) + "/hook", {}); },
    hookUrl: function (token) { return base + "/hooks/" + token; },
    /* Runs the saved workflow once, for real, with sample data. */
    run: function (id, sample) { return request("POST", "/workflows/" + encodeURIComponent(id) + "/run", sample || {}); },
    runs: function (id) { return request("GET", "/workflows/" + encodeURIComponent(id) + "/runs").then(function (d) { return d.runs || []; }); }
  };
})();
