import type { Meta, StoryObj } from '@storybook/react-vite';
import { A2uiRenderer } from '../components/A2uiRenderer';
import { BlueprintButton } from '../components/ui/primitives';
import { SkillsGateView } from '../components/views/SkillsGateView';
import { A2UI_PRESET_VALID, A2UI_PRESET_XSS_ATTACK } from '../lib/demo-data';

const meta: Meta<typeof A2uiRenderer> = {
  title: 'Athena Studio/A2uiRenderer',
  component: A2uiRenderer,
  tags: ['autodocs'],
};

export default meta;
type Story = StoryObj<typeof A2uiRenderer>;

export const ValidBlueprintSurface: Story = {
  args: {
    messages: A2UI_PRESET_VALID,
  },
};

export const RejectedXssAttack: Story = {
  args: {
    messages: A2UI_PRESET_XSS_ATTACK,
  },
};

export const BlueprintButtons = () => (
  <div className="flex flex-wrap gap-3 p-4 bg-[var(--bg-canvas)]">
    <BlueprintButton variant="primary">Run Extraction</BlueprintButton>
    <BlueprintButton variant="secondary">Inspect Tokens</BlueprintButton>
    <BlueprintButton variant="ghost">Reset</BlueprintButton>
  </div>
);

export const SkillsSecurityLedger = () => (
  <div className="p-4 bg-[var(--bg-canvas)]">
    <SkillsGateView />
  </div>
);
