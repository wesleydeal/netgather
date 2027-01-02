let csrfToken = '';

export function setCSRFToken(token: string) {
  csrfToken = token;
}

export async function apiJSON<T>(url: string, opts?: RequestInit): Promise<T> {
  const headers: Record<string, string> = {
    Accept: 'application/json',
    ...((opts?.headers as Record<string, string>) || {}),
  };
  const method = (opts?.method || 'GET').toUpperCase();
  if (method !== 'GET' && method !== 'HEAD') {
    if (csrfToken) headers['X-CSRF-Token'] = csrfToken;
    if (opts?.body && !headers['Content-Type']) {
      headers['Content-Type'] = 'application/json';
    }
  }
  const res = await fetch(url, { ...opts, headers });
  const text = await res.text();
  let data: unknown = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      if (!res.ok) throw new Error(text.trim() || `HTTP ${res.status}`);
    }
  }
  if (!res.ok) {
    const msg = data && typeof data === 'object' && 'error' in data ? String((data as { error?: unknown }).error || '') : '';
    throw new Error(msg || `Request failed (${res.status})`);
  }
  return data as T;
}
