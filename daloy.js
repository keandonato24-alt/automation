/* Small page runtime: fills each page's template from its Component class. */
(function () {
  var HOLE = /\{\{\s*([^}]+?)\s*\}\}/g;
  var WHOLE = /^\s*\{\{\s*([^}]+?)\s*\}\}\s*$/;
  function look(scope, path) {
    if (path === 'true') return true;
    if (path === 'false') return false;
    var parts = path.split('.'), v = scope;
    for (var i = 0; i < parts.length; i++) { if (v == null) return undefined; v = v[parts[i]]; }
    return v;
  }
  function fill(text, scope) {
    return text.replace(HOLE, function (_, p) { var v = look(scope, p); return v == null ? '' : String(v); });
  }
  function build(node, scope, out) {
    if (node.nodeType === 3) { out.appendChild(document.createTextNode(fill(node.nodeValue, scope))); return; }
    if (node.nodeType !== 1) return;
    var tag = node.localName, i;
    if (tag === 'sc-if') {
      var m = WHOLE.exec(node.getAttribute('value') || '');
      if (m && look(scope, m[1])) for (i = 0; i < node.childNodes.length; i++) build(node.childNodes[i], scope, out);
      return;
    }
    if (tag === 'sc-for') {
      var lm = WHOLE.exec(node.getAttribute('list') || ''), list = (lm && look(scope, lm[1])) || [];
      var as = node.getAttribute('as') || 'item';
      list.forEach(function (item, idx) {
        var s = Object.create(scope); s[as] = item; s.$index = idx;
        for (var k = 0; k < node.childNodes.length; k++) build(node.childNodes[k], s, out);
      });
      return;
    }
    var el = node.cloneNode(false), attrs = Array.prototype.slice.call(node.attributes);
    attrs.forEach(function (a) {
      var w = WHOLE.exec(a.value);
      if (a.name.indexOf('on') === 0 && w) {
        el.removeAttribute(a.name);
        var fn = look(scope, w[1]);
        if (typeof fn === 'function') el.addEventListener(a.name.slice(2), function (e) { e.preventDefault(); fn(e); });
      } else if (w) {
        var v = look(scope, w[1]);
        if (v == null || (v === false && a.name.indexOf('aria-') !== 0)) el.removeAttribute(a.name);
        else el.setAttribute(a.name, String(v));
      } else if (a.value.indexOf('{{') !== -1) {
        el.setAttribute(a.name, fill(a.value, scope));
      }
    });
    for (i = 0; i < node.childNodes.length; i++) build(node.childNodes[i], scope, el);
    out.appendChild(el);
  }
  function DCLogic(props) { this.props = props || {}; this.state = {}; }
  DCLogic.prototype.setState = function (patch) {
    this.state = Object.assign({}, this.state, patch);
    if (this._draw) this._draw();
  };
  DCLogic.prototype.forceUpdate = function () { if (this._draw) this._draw(); };
  window.DCLogic = DCLogic;
  window.mountPage = function (Component) {
    var tpl = document.getElementById('page-template'), root = document.getElementById('app');
    var c = new Component({}), first = true;
    c._draw = function () {
      var y = window.scrollY, frag = document.createDocumentFragment();
      var vals = c.renderVals(), kids = tpl.content.childNodes;
      for (var i = 0; i < kids.length; i++) build(kids[i], vals, frag);
      root.className = first ? '' : 'redraw';
      root.replaceChildren(frag);
      if (!first) window.scrollTo(0, y);
      first = false;
    };
    c._draw();
    if (c.componentDidMount) c.componentDidMount();
  };
})();
