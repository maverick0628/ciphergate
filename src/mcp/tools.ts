export interface McpToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, any>;
}

const REVEAL = {
  type: 'boolean',
  description:
    'Return the real value. It then stays in this conversation and its saved transcript. ' +
    'Leave it out to give a program a secret: run the program through mcp-wrap instead.',
};

export function createMcpTools(): McpToolDefinition[] {
  return [
    {
      name: 'get_secret',
      description: 'Check that a secret exists and is readable. Returns a masked value and the version, or the real value with reveal: true',
      inputSchema: {
        type: 'object',
        properties: {
          name: { type: 'string', description: 'The secret name (e.g., OPENAI_API_KEY)' },
          reveal: REVEAL,
        },
        required: ['name'],
      },
    },
    {
      name: 'list_secrets',
      description: 'List all secrets accessible to this consumer, with optional tag filter',
      inputSchema: {
        type: 'object',
        properties: {
          tag: { type: 'string', description: 'Optional tag to filter secrets' },
        },
      },
    },
    {
      name: 'get_env',
      description: 'List the variable names of a set of secrets as a dotenv block with hidden values, or the real values with reveal: true',
      inputSchema: {
        type: 'object',
        properties: {
          tag: { type: 'string' },
          names: { type: 'array', items: { type: 'string' } },
          reveal: REVEAL,
        },
      },
    },
    {
      name: 'rotation_report',
      description: 'Show which secrets are due or overdue for rotation',
      inputSchema: {
        type: 'object',
        properties: {},
      },
    },
  ];
}

/** Names only, from the metadata list, so no value is read or audited as read. */
async function hiddenEnv(args: { tag?: string; names?: string[] }, gatewayUrl: string, headers: Record<string, string>): Promise<string> {
  const query = args.tag ? `?tag=${encodeURIComponent(args.tag)}` : '';
  const res = await fetch(`${gatewayUrl}/v1/secrets${query}`, { headers });
  if (!res.ok) return await res.text();
  const { secrets } = await res.json() as { secrets: Array<{ name: string }> };
  // Read the list as /v1/env does, so both modes select the same secrets.
  const names = args.names?.join(',');
  const wanted = names ? new Set(names.split(',').map((n) => n.trim()).filter(Boolean)) : null;
  return secrets.filter((s) => !wanted || wanted.has(s.name)).map((s) => `${s.name}=<hidden>`).join('\n');
}

export async function handleToolCall(
  toolName: string,
  args: Record<string, any>,
  gatewayUrl: string,
  consumerKey: string,
): Promise<string> {
  const headers: Record<string, string> = {
    Authorization: `Bearer ${consumerKey}`,
    'Content-Type': 'application/json',
  };

  switch (toolName) {
    case 'get_secret': {
      const res = await fetch(`${gatewayUrl}/v1/secret/${encodeURIComponent(args.name as string)}`, { headers });
      const data = await res.json() as Record<string, any>;
      if (!res.ok) return JSON.stringify(data);
      const shown = { name: data.name, masked: data.masked, version: data.version };
      return JSON.stringify(args.reveal === true ? { ...shown, value: data.value } : shown);
    }
    case 'list_secrets': {
      const url = args.tag
        ? `${gatewayUrl}/v1/secrets?tag=${encodeURIComponent(args.tag as string)}`
        : `${gatewayUrl}/v1/secrets`;
      const res = await fetch(url, { headers });
      return await res.text();
    }
    case 'get_env': {
      // Without this, a single name passed as a string, or a blank one, would
      // select every secret.
      const validNames = args.names === undefined
        || (Array.isArray(args.names) && args.names.every((n: unknown) => typeof n === 'string' && n.trim() !== ''));
      if (!validNames) {
        return JSON.stringify({ error: 'bad_request', message: 'names must be an array of secret names' });
      }
      if (args.reveal !== true) return hiddenEnv({ tag: args.tag as string | undefined, names: args.names as string[] | undefined }, gatewayUrl, headers);
      const params = new URLSearchParams();
      if (args.tag) params.set('tag', args.tag as string);
      if (Array.isArray(args.names) && args.names.length > 0) {
        params.set('names', (args.names as string[]).join(','));
      }
      const res = await fetch(`${gatewayUrl}/v1/env?${params.toString()}`, { headers });
      return await res.text();
    }
    case 'rotation_report': {
      const res = await fetch(`${gatewayUrl}/v1/rotation-report`, { headers });
      return await res.text();
    }
    default:
      throw new Error(`Unknown tool: ${toolName}`);
  }
}
