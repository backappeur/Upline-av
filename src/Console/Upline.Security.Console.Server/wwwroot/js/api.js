// Accès à l'API d'administration. Les requêtes qui modifient l'état portent l'en-tête anti-CSRF.
(function () {
  const base = '/api/admin/v1';
  class ApiError extends Error {
    constructor(status, code, message) { super(message); this.status = status; this.code = code; }
  }
  async function request(method, path, body) {
    const headers = { 'Accept': 'application/json' };
    if (method !== 'GET') headers['X-Upline-Request'] = '1';
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(base + path, { method, headers, body: body === undefined ? undefined : JSON.stringify(body), credentials: 'same-origin', cache: 'no-store' });
    if (res.status === 401 && path !== '/auth/login') { window.dispatchEvent(new CustomEvent('upline:unauthorized')); }
    if (!res.ok) {
      let code = 'http', message = res.statusText || ('HTTP ' + res.status);
      try { const e = await res.json(); code = e.error || code; message = e.message || message; } catch (_) { /* corps vide */ }
      throw new ApiError(res.status, code, message);
    }
    if (res.status === 204) return null;
    const text = await res.text();
    return text ? JSON.parse(text) : null;
  }
  window.api = {
    ApiError,
    get: (p) => request('GET', p),
    post: (p, b) => request('POST', p, b === undefined ? {} : b),
    put: (p, b) => request('PUT', p, b),
    del: (p) => request('DELETE', p),
  };
})();
