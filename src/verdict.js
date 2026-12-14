// Turns all findings into one answer. Deliberately simple, so anyone can see why they got it.

export const SEVERITY_ORDER = { high: 0, medium: 1, low: 2 };

export function verdict(findings) {
  const count = { high: 0, medium: 0, low: 0 };
  for (const f of findings) count[f.severity] = (count[f.severity] || 0) + 1;
  if (count.high > 0) {
    return { level: 'red', title: 'Looks like a trap', summary: `${count.high} serious red flag${count.high > 1 ? 's' : ''}. Do not pay, do not send documents, and do not open or install anything they sent until you have verified them another way.`, count };
  }
  if (count.medium >= 2) {
    return { level: 'amber', title: 'Be careful', summary: 'Several warning signs. Verify the company through its own website or LinkedIn page, not through the links or numbers in this message.', count };
  }
  if (count.medium === 1) {
    return { level: 'amber', title: 'Mostly fine, one thing to check', summary: 'Nothing serious, but read the warning below before you go further.', count };
  }
  return {
    level: 'green', title: 'No red flags found',
    summary: `Nothing matched the known patterns${count.low ? ', just a few notes worth a glance' : ''}. That is not proof it is safe: scammers change their scripts, so still verify the company yourself.`,
    count,
  };
}

export const sortFindings = (list) => [...list].sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);
