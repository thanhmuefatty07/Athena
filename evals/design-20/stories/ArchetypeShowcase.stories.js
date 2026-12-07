import briefs from '../briefs.json';

function buildArchetypeCard(brief, converged = true) {
  const bg = brief.palette.bg;
  const surface = brief.palette.surface;
  const ink = converged ? brief.palette.ink : '#9ca3af';
  const accent = brief.palette.accent;
  const border = brief.palette.border;

  const wrapper = document.createElement('article');
  wrapper.style.cssText = [
    `background:${bg}`,
    `color:${ink}`,
    `border:1px solid ${border}`,
    'border-radius:10px',
    'padding:20px',
    'max-width:680px',
    'font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif',
  ].join(';');

  wrapper.innerHTML = `
    <div style="background:${surface};border:1px solid ${border};border-radius:8px;padding:16px;">
      <p style="margin:0 0 4px 0;font-size:13px;color:${brief.palette.muted};">${brief.domain}</p>
      <h1 style="margin:0 0 8px 0;font-size:22px;line-height:1.25;color:${ink};">${brief.title}</h1>
      <p style="margin:0 0 14px 0;font-size:15px;">Primary Signal: <strong>${brief.primary_metric}</strong></p>
      <button type="button" aria-label="${brief.cta_label}" style="min-height:44px;padding:10px 16px;border-radius:6px;border:1px solid ${accent};background:${accent};color:#ffffff;font-weight:600;cursor:pointer;">
        ${brief.cta_label}
      </button>
    </div>
  `;
  return wrapper;
}

export default {
  title: 'Athena/Design20 Archetype Showcase',
  argTypes: {
    archetypeIndex: {
      control: { type: 'number', min: 0, max: briefs.length - 1, step: 1 },
    },
    converged: { control: 'boolean' },
  },
};

export const DevOpsDashboardConverged = {
  args: {
    archetypeIndex: 0,
    converged: true,
  },
  render: ({ archetypeIndex = 0, converged = true }) => {
    const brief = briefs[archetypeIndex] ?? briefs[0];
    return buildArchetypeCard(brief, converged);
  },
};

export const FintechLedgerConverged = {
  render: () => buildArchetypeCard(briefs[1], true),
};
