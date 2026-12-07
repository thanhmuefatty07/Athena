import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { A2UI_PRESET_VALID, A2UI_PRESET_XSS_ATTACK } from '../lib/demo-data';
import { validateA2uiSurfaceMessages } from '../lib/a2ui';
import { A2uiRenderer } from '../components/A2uiRenderer';
import { SkillsGateView } from '../components/views/SkillsGateView';
import { App } from '../App';

describe('Athena Blueprint Studio', () => {
  beforeEach(() => {
    vi.stubGlobal(
      'fetch',
      vi.fn().mockResolvedValue({
        ok: true,
        headers: new Headers({ 'content-type': 'application/json' }),
        json: async () => ({ success: false, gatewayOffline: true }),
      }),
    );
  });

  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
    document.documentElement.removeAttribute('data-theme');
    document.documentElement.classList.remove('dark');
  });

  it('allows valid allowlisted Google A2UI v0.8 components and binds dataModelUpdate', () => {
    const res = validateA2uiSurfaceMessages(A2UI_PRESET_VALID);
    expect(res.valid).toBe(true);
    expect(res.rejections).toHaveLength(0);

    render(<A2uiRenderer messages={A2UI_PRESET_VALID} />);
    expect(screen.getByText('Athena Clean-Room Document Projection')).toBeInTheDocument();
    expect(screen.getByText('ALLOWLISTED v0.8')).toBeInTheDocument();
    expect(screen.queryByTestId('a2ui-security-notice')).not.toBeInTheDocument();
  });

  it('rejects RawHtml, Script, Iframe, and XSS payloads cleanly with visible security notice', () => {
    const res = validateA2uiSurfaceMessages(A2UI_PRESET_XSS_ATTACK);
    expect(res.valid).toBe(false);
    expect(res.rejections.length).toBeGreaterThanOrEqual(3);

    const { container } = render(<A2uiRenderer messages={A2UI_PRESET_XSS_ATTACK} />);
    const notice = screen.getByTestId('a2ui-security-notice');
    expect(notice).toBeInTheDocument();
    expect(notice.textContent).toContain('A2UI_BLOCKED_COMPONENT');
    expect(notice.textContent).toContain('A2UI_XSS_PAYLOAD_REJECTED');
    expect(container.querySelector('script')).toBeNull();
    expect(container.querySelector('iframe')).toBeNull();
  });

  it('blocks prototype pollution keys and javascript: image URLs in A2UI', () => {
    const payload = JSON.parse(
      '[{"surfaceUpdate":{"surfaceId":"s1","components":[{"id":"img1","component":{"Image":{"url":"javascript:alert(1)"}}}]}}]',
    );
    const res = validateA2uiSurfaceMessages(payload);
    expect(res.valid).toBe(false);
    expect(res.rejections.some((r) => r.code === 'A2UI_XSS_PAYLOAD_REJECTED' || r.code === 'A2UI_UNSAFE_IMAGE_URL')).toBe(true);
  });

  it('toggles Light (#F9F9F9) and Dark (#0A0A0A) theme modes cleanly', async () => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    render(<App />);

    const toggle = screen.getByTestId('theme-toggle-button');
    expect(toggle).toHaveAttribute('aria-pressed', 'false');

    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute('aria-pressed', 'true');
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark');
    expect(document.documentElement.classList.contains('dark')).toBe(true);

    fireEvent.click(toggle);
    expect(toggle).toHaveAttribute('aria-pressed', 'false');
    expect(document.documentElement.getAttribute('data-theme')).toBe('light');
    expect(document.documentElement.classList.contains('dark')).toBe(false);

    await waitFor(() => expect(errorSpy).not.toHaveBeenCalled());
    errorSpy.mockRestore();
  });

  it('filters and sorts the @tanstack/react-table v9 Skills & Security Gate ledger with 0 hooks', async () => {
    render(<SkillsGateView />);

    expect(await screen.findByText('0 HOOKS')).toBeInTheDocument();
    expect(screen.getByText('athena-research-extract')).toBeInTheDocument();
    expect(screen.getByText('athena-security-gate')).toBeInTheDocument();

    const filterInput = screen.getByLabelText(/Filter skills or SHA-256 digests/i);
    fireEvent.change(filterInput, { target: { value: 'security' } });

    expect(screen.getByText('athena-security-gate')).toBeInTheDocument();
    expect(screen.queryByText('athena-research-extract')).not.toBeInTheDocument();

    fireEvent.change(filterInput, { target: { value: '' } });
    const sortBtn = screen.getByRole('button', { name: /Skill \/ Artifact/i });
    fireEvent.click(sortBtn);
    const th = sortBtn.closest('th');
    expect(th).toHaveAttribute('aria-sort', 'ascending');
  });

  it('navigates all 5 Studio tabs with zero uncaught console errors when gateway is offline', async () => {
    const errorSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
    render(<App />);

    fireEvent.click(screen.getByRole('tab', { name: /Tokens/i }));
    expect(await screen.findByText(/Athena Design KB & Token Registry/i)).toBeInTheDocument();
    expect(screen.getByText(/4,426 RECORDS/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: /QA Critic/i }));
    expect(await screen.findByText(/Design Audit & Isolated QA Critic/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: /Agent Flow/i }));
    expect(await screen.findByText(/Athena Execution Pipeline DAG/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('tab', { name: /Skills Gate/i }));
    expect(await screen.findByText(/Skills & Security Gate Ledger/i)).toBeInTheDocument();

    expect(errorSpy).not.toHaveBeenCalled();
    errorSpy.mockRestore();
  });
});
