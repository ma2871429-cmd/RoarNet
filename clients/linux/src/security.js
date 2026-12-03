export function secureServiceUrl(value, label = 'Service URL') {
  let url;

  try {
    url = new URL(String(value).trim());
  } catch {
    throw new Error(`${label} is invalid.`);
  }

  if (url.username || url.password) {
    throw new Error(`${label} must not contain embedded credentials.`);
  }

  const hostname = url.hostname.toLowerCase();
  const loopback = [
    'localhost',
    '127.0.0.1',
    '[::1]'
  ].includes(hostname);

  if (url.protocol !== 'https:' && !(url.protocol === 'http:' && loopback)) {
    throw new Error(
      `${label} must use HTTPS. HTTP is allowed only for localhost, 127.0.0.1, or ::1.`
    );
  }

  if (!['https:', 'http:'].includes(url.protocol)) {
    throw new Error(`${label} must use HTTP or HTTPS.`);
  }

  return url.toString().replace(/\/+$/, '');
}
