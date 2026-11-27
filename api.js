window.api = async function (method, url, body) {
  const options = { method, headers: {} };
  if (body !== undefined) {
    options.headers['Content-Type'] = 'application/json';
    options.body = JSON.stringify(body);
  }
  const res = await fetch(url, options);
  let data = {};
  try { data = await res.json(); } catch {}
  if (res.status === 401 && !url.endsWith('/api/login')) {
    location.replace('/');
    throw new Error('Не авторизован');
  }
  if (!res.ok) throw new Error(data.error || ('HTTP ' + res.status));
  return data;
};
