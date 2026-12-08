import { useState } from 'react';
import type { Meta, StoryObj } from '@storybook/react-vite';
import { A2uiRenderer } from '../components/A2uiRenderer';
import { BlueprintButton } from '../components/ui/primitives';
import { SkillsGateView } from '../components/views/SkillsGateView';
import { ArchitecturalGridStage } from '../components/art/ArchitecturalGridStage';
import { ScrambleTelemetryTag } from '../components/craft/ScrambleTelemetryTag';
import { KineticEditorialHeading } from '../components/craft/KineticEditorialHeading';
import { BeamCommandInput } from '../components/craft/BeamCommandInput';
import { AgentSetupBar } from '../components/craft/AgentSetupBar';
import { PipelineWaterfall } from '../components/craft/PipelineWaterfall';
import {
  DotIconExtract,
  DotIconFlow,
  DotIconQa,
  DotIconSearch,
  DotIconSkills,
  DotIconStream,
  DotIconTokens,
} from '../components/art/DotMatrixIcons';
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
    <BlueprintButton variant="ember">Ember Action</BlueprintButton>
    <BlueprintButton variant="secondary">Inspect Tokens</BlueprintButton>
    <BlueprintButton variant="ghost">Reset</BlueprintButton>
  </div>
);

export const SkillsSecurityLedger = () => (
  <div className="p-4 bg-[var(--bg-canvas)]">
    <SkillsGateView />
  </div>
);

export const ArchitecturalHeroStageBlueprint = () => {
  const [url, setUrl] = useState('https://example.org/docs/architecture');
  return (
    <div className="p-4 bg-[var(--bg-canvas)]">
      <ArchitecturalGridStage theme="light" gatewayMode="live" parserBackend="lexbor-simd">
        <div className="max-w-2xl mx-auto text-center space-y-5">
          <KineticEditorialHeading
            lineOne="Clean-room web intelligence"
            lineTwoPrefix="engineered for"
            accentWord="agents"
          />
          <div className="rounded-[6px] border border-[var(--border-hairline)] bg-[var(--bg-elevated)] px-4 py-3 text-left">
            <BeamCommandInput
              id="story-beam-url"
              label="Target URL"
              value={url}
              onChange={setUrl}
              placeholder="https://example.org/docs"
            />
          </div>
          <AgentSetupBar />
        </div>
      </ArchitecturalGridStage>
    </div>
  );
};

export const CobaltPerspectiveWireframeStage = () => (
  <div data-theme="cobalt" className="p-4 bg-[#1235B8]">
    <ArchitecturalGridStage theme="cobalt" gatewayMode="live" parserBackend="lexbor-simd">
      <div className="max-w-2xl mx-auto text-center space-y-4">
        <KineticEditorialHeading
          lineOne="Structured document rooms"
          lineTwoPrefix="rendered in"
          accentWord="cobalt"
        />
        <div className="flex justify-center gap-3">
          <ScrambleTelemetryTag label="200 OK" />
          <ScrambleTelemetryTag label="AAE/1 JSONL" />
          <ScrambleTelemetryTag label="BLAKE3" />
        </div>
      </div>
    </ArchitecturalGridStage>
  </div>
);

export const DotMatrixAndWaterfall = () => (
  <div className="p-5 bg-[var(--bg-elevated)] space-y-6">
    <div className="flex flex-wrap items-center gap-4 text-[var(--text-primary)]">
      <DotIconSearch className="w-5 h-5" />
      <DotIconExtract className="w-5 h-5" />
      <DotIconStream className="w-5 h-5" />
      <DotIconTokens className="w-5 h-5" />
      <DotIconQa className="w-5 h-5" />
      <DotIconFlow className="w-5 h-5" />
      <DotIconSkills className="w-5 h-5" />
    </div>
    <PipelineWaterfall
      stages={[
        { id: '1', label: '01 SSRF + Legal Gate', detail: 'robots.txt', status: 'verified', offsetPct: 0, spanPct: 24 },
        { id: '2', label: '02 Lexbor 32B Arena', detail: 'lexbor-simd', status: 'verified', offsetPct: 20, spanPct: 30 },
        { id: '3', label: '03 TOON Projection', detail: 'main-content', status: 'active', offsetPct: 46, spanPct: 28 },
        { id: '4', label: '04 Isolated QA Critic', detail: '34 rules', status: 'ready', offsetPct: 70, spanPct: 30 },
      ]}
    />
  </div>
);
