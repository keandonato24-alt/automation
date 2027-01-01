/* Trigvo login, talking straight to Amazon Cognito's public user-pool API. No build step, no libraries. */
(function () {
  var KEY = "trigvo.session";
  var cfg = window.TRIGVO_CONFIG || {};

  function configured() {
    return /^[a-z]{2}(-[a-z]+)+-\d$/.test(cfg.region || "") && /^[A-Za-z0-9]{10,}$/.test(cfg.clientId || "") && cfg.clientId.indexOf("PUT_") !== 0;
  }

  function googleReady() {
    return configured() && /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(cfg.domain || "") && cfg.domain.indexOf("put_") !== 0;
  }

  function b64url(bytes) {
    var s = ""; for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }
  function randomString(n) {
    var bytes = new Uint8Array(n); crypto.getRandomValues(bytes); return b64url(bytes);
  }
  function token(params) {
    var body = Object.keys(params).map(function (k) { return encodeURIComponent(k) + "=" + encodeURIComponent(params[k]); }).join("&");
    return fetch("https://" + cfg.domain + "/oauth2/token", {
      method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: body
    }).then(function (res) {
      return res.json().then(function (data) {
        if (!res.ok || !data.access_token) throw fail("OAuth", "Google sign-in didn't finish (" + (data.error || res.status) + "). Please try again.");
        return { IdToken: data.id_token, AccessToken: data.access_token, RefreshToken: data.refresh_token, ExpiresIn: data.expires_in };
      }, function () { throw fail("OAuth", "Google sign-in didn't finish. Please try again."); });
    }, function () {
      throw fail("Network", "Can't reach the login service. Check your connection and try again.");
    });
  }

  var FRIENDLY = {
    UsernameExistsException: "An account with this email already exists. Try logging in instead.",
    UserNotFoundException: "Wrong email or password.",
    NotAuthorizedException: "Wrong email or password.",
    CodeMismatchException: "That code isn't right. Check the latest email and try again.",
    ExpiredCodeException: "That code has expired. Ask for a new one.",
    LimitExceededException: "Too many tries. Please wait a few minutes and try again.",
    TooManyRequestsException: "Too many tries. Please wait a few minutes and try again.",
    TooManyFailedAttemptsException: "Too many tries. Please wait a few minutes and try again.",
    ResourceNotFoundException: "Login isn't set up correctly yet (the client ID or region doesn't match)."
  };

  function fail(type, message) {
    var e = new Error(message); e.type = type; return e;
  }

  function call(action, body) {
    if (!configured()) return Promise.reject(fail("NotConfigured", "Login isn't connected yet."));
    return fetch("https://cognito-idp." + cfg.region + ".amazonaws.com/", {
      method: "POST",
      headers: { "Content-Type": "application/x-amz-json-1.1", "X-Amz-Target": "AWSCognitoIdentityProviderService." + action },
      body: JSON.stringify(body)
    }).then(function (res) {
      return res.text().then(function (text) {
        var data = {};
        try { data = text ? JSON.parse(text) : {}; } catch (err) { data = {}; }
        if (res.ok) return data;
        var type = String(data.__type || "").split("#").pop() || "Error";
        var raw = data.message || data.Message || "";
        var msg = FRIENDLY[type];
        if (type === "InvalidPasswordException") msg = "That password is too weak. Use at least 8 characters with a capital letter, a small letter, a number and a symbol.";
        if (type === "InvalidParameterException" && /USER_PASSWORD_AUTH/.test(raw)) msg = "Login isn't fully set up: turn on ALLOW_USER_PASSWORD_AUTH for the app client in Cognito.";
        if (type === "NotAuthorizedException" && /secret/i.test(raw)) msg = "Login isn't set up correctly: the app client must not have a client secret.";
        throw fail(type, msg || raw || "Something went wrong. Please try again.");
      });
    }, function () {
      throw fail("Network", "Can't reach the login service. Check your connection and try again.");
    });
  }

  function decode(jwt) {
    try {
      var part = jwt.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
      while (part.length % 4) part += "=";
      return JSON.parse(decodeURIComponent(escape(atob(part))));
    } catch (err) { return {}; }
  }

  function read() {
    try { return JSON.parse(localStorage.getItem(KEY) || "null"); } catch (err) { return null; }
  }
  function write(s) {
    try { if (s) localStorage.setItem(KEY, JSON.stringify(s)); else localStorage.removeItem(KEY); } catch (err) { /* storage can be unavailable */ }
  }
  function keep(result, previous) {
    var claims = decode(result.IdToken || "");
    var s = {
      idToken: result.IdToken, accessToken: result.AccessToken,
      refreshToken: result.RefreshToken || (previous && previous.refreshToken) || "",
      expiresAt: Date.now() + (result.ExpiresIn || 3600) * 1000,
      email: claims.email || (previous && previous.email) || "",
      via: (previous && previous.via) || "password"
    };
    write(s); return s;
  }

  var api = {
    configured: configured,

    signUp: function (email, password) {
      return call("SignUp", { ClientId: cfg.clientId, Username: email, Password: password, UserAttributes: [{ Name: "email", Value: email }] });
    },
    confirm: function (email, code) {
      return call("ConfirmSignUp", { ClientId: cfg.clientId, Username: email, ConfirmationCode: code });
    },
    resend: function (email) {
      return call("ResendConfirmationCode", { ClientId: cfg.clientId, Username: email });
    },
    logIn: function (email, password) {
      return call("InitiateAuth", { AuthFlow: "USER_PASSWORD_AUTH", ClientId: cfg.clientId, AuthParameters: { USERNAME: email, PASSWORD: password } })
        .then(function (data) {
          if (!data.AuthenticationResult) throw fail("Challenge", "This account needs an extra sign-in step that this page doesn't support yet.");
          return keep(data.AuthenticationResult, { email: email });
        });
    },
    googleReady: googleReady,

    /* Sends the browser to Google (through Cognito). The visitor comes back to this same page with ?code=... */
    startGoogle: function (next) {
      if (!googleReady()) return Promise.reject(fail("NotConfigured", "Google sign-in isn't connected yet."));
      if (!window.crypto || !crypto.subtle) return Promise.reject(fail("OAuth", "Google sign-in needs a secure (https) page."));
      var verifier = randomString(48), state = randomString(24);
      var redirect = location.origin + location.pathname;
      return crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier)).then(function (hash) {
        sessionStorage.setItem("trigvo.oauth", JSON.stringify({ verifier: verifier, state: state, redirect: redirect, next: next || "" }));
        var q = {
          identity_provider: "Google", response_type: "code", client_id: cfg.clientId, redirect_uri: redirect,
          scope: "openid email", state: state, code_challenge: b64url(new Uint8Array(hash)), code_challenge_method: "S256"
        };
        location.assign("https://" + cfg.domain + "/oauth2/authorize?" + Object.keys(q).map(function (k) { return k + "=" + encodeURIComponent(q[k]); }).join("&"));
      });
    },

    /* Call on page load. Resolves to null when this isn't a return from Google, or to { session, next } when it is. */
    finishGoogle: function () {
      var p = new URLSearchParams(location.search);
      if (!p.get("code") && !p.get("error")) return Promise.resolve(null);
      var saved = null;
      try { saved = JSON.parse(sessionStorage.getItem("trigvo.oauth") || "null"); } catch (err) { saved = null; }
      sessionStorage.removeItem("trigvo.oauth");
      history.replaceState(null, "", location.pathname);
      if (p.get("error")) return Promise.reject(fail("OAuth", "Google sign-in was cancelled or refused. " + (p.get("error_description") || "")));
      if (!saved || saved.state !== p.get("state")) return Promise.reject(fail("OAuth", "Google sign-in couldn't be verified. Please try again."));
      return token({ grant_type: "authorization_code", client_id: cfg.clientId, code: p.get("code"), redirect_uri: saved.redirect, code_verifier: saved.verifier })
        .then(function (result) { return { session: keep(result, { via: "google" }), next: saved.next }; });
    },

    forgot: function (email) {
      return call("ForgotPassword", { ClientId: cfg.clientId, Username: email });
    },
    reset: function (email, code, password) {
      return call("ConfirmForgotPassword", { ClientId: cfg.clientId, Username: email, ConfirmationCode: code, Password: password });
    },

    /* Resolves to the current session ({ email, idToken, accessToken }) or null. Refreshes quietly when it can. */
    session: function () {
      var s = read();
      if (!s || !s.accessToken) return Promise.resolve(null);
      if (s.expiresAt - Date.now() > 60000) return Promise.resolve(s);
      if (!s.refreshToken) { write(null); return Promise.resolve(null); }
      var renew = s.via === "google" && googleReady()
        ? token({ grant_type: "refresh_token", client_id: cfg.clientId, refresh_token: s.refreshToken })
        : call("InitiateAuth", { AuthFlow: "REFRESH_TOKEN_AUTH", ClientId: cfg.clientId, AuthParameters: { REFRESH_TOKEN: s.refreshToken } })
            .then(function (data) { return data.AuthenticationResult || null; });
      return renew
        .then(function (result) {
          if (!result) { write(null); return null; }
          return keep(result, s);
        }, function (err) {
          if (err.type === "Network") return s;
          write(null); return null;
        });
    },

    logOut: function () {
      var s = read();
      write(null);
      if (!s || !s.refreshToken || !configured()) return Promise.resolve();
      return call("RevokeToken", { ClientId: cfg.clientId, Token: s.refreshToken }).then(function () {}, function () {});
    },

    /* Use on pages that need an account. Sends visitors to the login page and comes back afterwards. */
    requireLogin: function () {
      if (!configured()) return Promise.resolve(null);
      return api.session().then(function (s) {
        if (!s) {
          var page = location.pathname.split("/").pop() || "index.html";
          location.replace("login.html?next=" + encodeURIComponent(page));
        }
        return s;
      });
    }
  };

  window.TrigvoAuth = api;
})();
