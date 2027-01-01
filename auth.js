/* Trigvo login, talking straight to Amazon Cognito's public user-pool API. No build step, no libraries. */
(function () {
  var KEY = "trigvo.session";
  var cfg = window.TRIGVO_CONFIG || {};

  function configured() {
    return /^[a-z]{2}(-[a-z]+)+-\d$/.test(cfg.region || "") && /^[A-Za-z0-9]{10,}$/.test(cfg.clientId || "") && cfg.clientId.indexOf("PUT_") !== 0;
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
      email: claims.email || (previous && previous.email) || ""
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
      return call("InitiateAuth", { AuthFlow: "REFRESH_TOKEN_AUTH", ClientId: cfg.clientId, AuthParameters: { REFRESH_TOKEN: s.refreshToken } })
        .then(function (data) {
          if (!data.AuthenticationResult) { write(null); return null; }
          return keep(data.AuthenticationResult, s);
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
