// fetch with a deadline, so one slow public service can never leave the page spinning
export function timedFetch(ms = 12000) {
  return (url, init = {}) => {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), ms);
    return fetch(url, { ...init, signal: ctrl.signal }).finally(() => clearTimeout(timer));
  };
}
