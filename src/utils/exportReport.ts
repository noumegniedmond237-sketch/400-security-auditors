import type { ScanResult, Language } from '../types';
import { Severity } from '../types';
import { translations } from '../translations';

/**
 * Generate a human-readable Markdown report from a set of scan findings.
 *
 * The report is structured so that it renders nicely on GitHub / any Markdown
 * viewer, and is also a good source for "Print to PDF" from a browser.
 */
export const generateMarkdownReport = (
  results: ScanResult[],
  targetUrl: string,
  language: Language,
): string => {
  const t = translations[language];
  const now = new Date();
  const dateStr = now.toLocaleString(language === 'fr' ? 'fr-FR' : 'en-US');

  const severityOrder = [
    Severity.Critical,
    Severity.High,
    Severity.Medium,
    Severity.Low,
    Severity.Info,
  ];

  // Tally counts for the executive summary.
  const counts: Record<Severity, number> = {
    [Severity.Critical]: 0,
    [Severity.High]: 0,
    [Severity.Medium]: 0,
    [Severity.Low]: 0,
    [Severity.Info]: 0,
  };
  for (const r of results) {
    if (r.severity in counts) counts[r.severity] += 1;
  }

  const lines: string[] = [];
  lines.push(`# ${t.scanReportTitle}`);
  lines.push('');
  lines.push(`- **${t.targetUrlLabel}** ${targetUrl}`);
  lines.push(`- **${t.scanInProgress.replace(/[[\]]/g, '')}:** ${dateStr}`);
  lines.push('');

  // Executive summary
  lines.push(`## ${t.visualSummaryTitle}`);
  lines.push('');
  lines.push('| Severity | Count |');
  lines.push('| --- | --- |');
  for (const sev of severityOrder) {
    if (counts[sev] > 0) {
      lines.push(`| ${t.severities[sev]} | ${counts[sev]} |`);
    }
  }
  lines.push(`| **Total** | **${results.length}** |`);
  lines.push('');

  // Findings detail
  const sorted = [...results].sort(
    (a, b) => severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity),
  );

  if (sorted.length === 0) {
    lines.push(`> ${t.noVulnerabilitiesFound}`);
    lines.push('');
  } else {
    for (let i = 0; i < sorted.length; i++) {
      const r = sorted[i];
      const vulnerabilityName = language === 'fr' ? r.vulnerability_fr : r.vulnerability_en;
      const descriptionText = language === 'fr' ? r.description_fr : r.description_en;
      const recommendationText = language === 'fr' ? r.recommendation_fr : r.recommendation_en;

      lines.push(`## ${i + 1}. ${vulnerabilityName}`);
      lines.push('');
      lines.push(`- **${t.severities[r.severity] ?? r.severity}**`);
      lines.push(`- **${t.affectedComponentLabel}** \`${r.affected_component || '—'}\``);
      lines.push('');
      lines.push(`**${t.descriptionLabel}** ${descriptionText}`);
      lines.push('');
      lines.push(`**${t.recommendationLabel}** ${recommendationText}`);
      lines.push('');
      lines.push('---');
      lines.push('');
    }
  }

  lines.push('');
  lines.push(`> ${t.passiveAnalysisNote}`);

  return lines.join('\n');
};

/** Trigger a browser download of a text file with the given content. */
export const downloadTextFile = (
  content: string,
  filename: string,
  mimeType: 'text/markdown' | 'application/json' | 'text/plain' = 'text/plain',
): void => {
  const blob = new Blob([content], { type: `${mimeType};charset=utf-8` });
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  // Release the object URL on the next tick so the download has time to start.
  setTimeout(() => URL.revokeObjectURL(url), 100);
};

/**
 * Open a printable report in a new tab. The user can then use "Save as PDF"
 * from the browser's print dialog. We inject a minimal print stylesheet so the
 * output is clean (dark hacker theme is not printable, so we force light colors).
 */
export const printReport = (markdown: string, title: string): void => {
  const printWindow = window.open('', '_blank', 'noopener,noreferrer');
  if (!printWindow) {
    alert('Please allow pop-ups to print the report.');
    return;
  }

  // Very small Markdown -> HTML conversion limited to what our report uses:
  // headings, bold, inline code, lists, blockquotes, tables and hr.
  const html = markdownToHtml(markdown);

  printWindow.document.write(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>${escapeHtml(title)}</title>
<style>
  :root { color-scheme: light; }
  body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; line-height: 1.6; color: #111; max-width: 800px; margin: 2rem auto; padding: 0 1rem; }
  h1 { border-bottom: 2px solid #333; padding-bottom: .3rem; }
  h2 { margin-top: 2rem; border-bottom: 1px solid #ddd; padding-bottom: .2rem; }
  table { border-collapse: collapse; width: 100%; margin: 1rem 0; }
  th, td { border: 1px solid #999; padding: .4rem .6rem; text-align: left; }
  th { background: #f0f0f0; }
  code { background: #f4f4f4; padding: .1rem .3rem; border-radius: 3px; font-family: ui-monospace, monospace; word-break: break-all; }
  blockquote { border-left: 4px solid #888; margin: 1rem 0; padding: .2rem 1rem; color: #444; background: #fafafa; }
  hr { border: none; border-top: 1px solid #ddd; margin: 1.5rem 0; }
  @media print {
    body { margin: 0; max-width: none; }
    h2 { page-break-after: avoid; }
  }
</style>
</head>
<body>
${html}
</body>
</html>`);
  printWindow.document.close();
  // Give the new document a tick to lay out before opening the print dialog.
  setTimeout(() => printWindow.print(), 300);
};

const escapeHtml = (s: string): string =>
  s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');

/**
 * Minimal Markdown -> HTML renderer covering ONLY the subset produced by
 * `generateMarkdownReport`. Not a general-purpose Markdown parser.
 */
const markdownToHtml = (md: string): string => {
  const lines = md.split('\n');
  const out: string[] = [];
  let inTable = false;

  const inline = (s: string): string =>
    s
      .replace(/`([^`]+)`/g, (_, c) => `<code>${escapeHtml(c)}</code>`)
      .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];

    // Table detection: a header row followed by a separator row.
    if (line.startsWith('|') && lines[i + 1]?.startsWith('|') && /---/.test(lines[i + 1])) {
      if (inTable) out.push('</tbody></table>');
      out.push('<table><thead><tr>');
      line
        .slice(1, -1)
        .split('|')
        .forEach((cell) => out.push(`<th>${inline(cell.trim())}</th>`));
      out.push('</tr></thead><tbody>');
      inTable = true;
      i++; // skip separator
      continue;
    }
    if (line.startsWith('|') && inTable) {
      out.push('<tr>');
      line
        .slice(1, -1)
        .split('|')
        .forEach((cell) => out.push(`<td>${inline(cell.trim())}</td>`));
      out.push('</tr>');
      continue;
    }
    if (inTable) {
      out.push('</tbody></table>');
      inTable = false;
    }

    if (line.startsWith('# ')) {
      out.push(`<h1>${inline(line.slice(2))}</h1>`);
    } else if (line.startsWith('## ')) {
      out.push(`<h2>${inline(line.slice(3))}</h2>`);
    } else if (line.startsWith('> ')) {
      out.push(`<blockquote>${inline(line.slice(2))}</blockquote>`);
    } else if (line === '---') {
      out.push('<hr />');
    } else if (line === '') {
      out.push('');
    } else {
      out.push(`<p>${inline(line)}</p>`);
    }
  }
  if (inTable) out.push('</tbody></table>');
  return out.join('\n');
};
