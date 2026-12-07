import { defineConfig, type ProxyOptions } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

function createGatewayProxyConfig(): Record<string, ProxyOptions> {
  const target = process.env.ATHENA_GATEWAY_URL || 'http://127.0.0.1:8787';
  const apiToken = process.env.ATHENA_STUDIO_API_TOKEN || '';

  const shared: ProxyOptions = {
    target,
    changeOrigin: true,
    configure(proxy) {
      proxy.on('proxyReq', (proxyReq) => {
        if (apiToken) {
          proxyReq.setHeader('Authorization', `Bearer ${apiToken}`);
        }
      });
      proxy.on('error', (_err, req, res) => {
        if (res && 'writeHead' in res && !res.headersSent) {
          res.writeHead(200, {
            'Content-Type': 'application/json; charset=utf-8',
            'X-Athena-Gateway-Mode': 'demo-offline',
          });
          res.end(
            JSON.stringify({
              success: false,
              gatewayOffline: true,
              path: req.url || '',
              error: 'Athena gateway offline; studio switched to clean-room demo telemetry.',
            }),
          );
        }
      });
    },
  };

  return {
    '/v2': { ...shared },
    '/.well-known': { ...shared },
    '/utcp': { ...shared },
  };
}

export default defineConfig({
  plugins: [react(), tailwindcss()],
  define: {
    'process.env.IS_PREACT': JSON.stringify('false'),
  },
  server: {
    host: '127.0.0.1',
    proxy: createGatewayProxyConfig(),
  },
  preview: {
    host: '127.0.0.1',
    proxy: createGatewayProxyConfig(),
  },
});
