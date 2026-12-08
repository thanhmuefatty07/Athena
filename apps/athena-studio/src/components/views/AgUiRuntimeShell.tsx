import React, { useMemo } from 'react';
import {
  AssistantRuntimeProvider,
  useLocalRuntime,
  type ChatModelAdapter,
} from '@assistant-ui/react';
import { runAgUiStream } from '../../lib/gateway';
import type { AgUiEventRecord, GatewayMode } from '../../lib/types';

export interface AgUiRuntimeShellProps {
  targetUrl: string;
  chatInput: string;
  onModeDetected?: (mode: GatewayMode) => void;
  onEvents: (events: AgUiEventRecord[]) => void;
  children: React.ReactNode;
}

export default function AgUiRuntimeShell({
  targetUrl,
  chatInput,
  onModeDetected,
  onEvents,
  children,
}: AgUiRuntimeShellProps) {
  const chatModelAdapter = useMemo<ChatModelAdapter>(
    () => ({
      async run({ messages }) {
        const latest = messages[messages.length - 1];
        const promptText =
          latest?.content
            ?.filter((c): c is { type: 'text'; text: string } => c.type === 'text')
            .map((c) => c.text)
            .join('\n') || chatInput;
        const collected: AgUiEventRecord[] = [];
        const mode = await runAgUiStream(
          { url: targetUrl, query: promptText },
          (evt) => collected.push(evt),
        );
        onModeDetected?.(mode);
        onEvents(collected);
        const textMsg = collected.find((e) => e.type === 'TEXT_MESSAGE_CONTENT');
        const reply =
          typeof textMsg?.payload?.delta === 'string'
            ? textMsg.payload.delta
            : `Completed AG-UI run (${collected.length} events, mode=${mode}).`;
        return {
          content: [{ type: 'text' as const, text: reply }],
        };
      },
    }),
    [chatInput, onEvents, onModeDetected, targetUrl],
  );

  const runtime = useLocalRuntime(chatModelAdapter);

  return <AssistantRuntimeProvider runtime={runtime}>{children}</AssistantRuntimeProvider>;
}
