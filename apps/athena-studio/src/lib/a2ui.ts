export const ALLOWED_A2UI_COMPONENTS = new Set([
  'AudioPlayer',
  'Badge',
  'Button',
  'Card',
  'CheckBox',
  'Code',
  'Column',
  'DateTimeInput',
  'Divider',
  'Icon',
  'Image',
  'List',
  'Modal',
  'MultipleChoice',
  'Row',
  'Slider',
  'Tabs',
  'Text',
  'TextField',
  'Video',
] as const);

export type AllowedA2uiComponentName =
  | 'AudioPlayer'
  | 'Badge'
  | 'Button'
  | 'Card'
  | 'CheckBox'
  | 'Code'
  | 'Column'
  | 'DateTimeInput'
  | 'Divider'
  | 'Icon'
  | 'Image'
  | 'List'
  | 'Modal'
  | 'MultipleChoice'
  | 'Row'
  | 'Slider'
  | 'Tabs'
  | 'Text'
  | 'TextField'
  | 'Video';

const FORBIDDEN_KEYS = new Set([
  '__proto__',
  'constructor',
  'prototype',
  '__definegetter__',
  '__definesetter__',
  '__lookupgetter__',
  '__lookupsetter__',
  'dangerouslysetinnerhtml',
  'innerhtml',
  'outerhtml',
  'srcdoc',
  'rawhtml',
]);

const RAW_HTML_PATTERNS: RegExp[] = [
  /<script\b/i,
  /<\/script/i,
  /<iframe\b/i,
  /<object\b/i,
  /<embed\b/i,
  /<svg\b/i,
];

const XSS_PATTERNS: RegExp[] = [
  ...RAW_HTML_PATTERNS,
  /javascript:/i,
  /vbscript:/i,
  /data:text\/html/i,
  /data:image\/svg\+xml/i,
  /\bon[a-z]{2,}\s*=/i,
];

const URL_OR_ACTION_KEYS = new Set([
  'url',
  'src',
  'href',
  'link',
  'action',
  'uri',
  'endpoint',
  'sourceurl',
  'imageurl',
  'target',
]);

function isUrlOrActionKey(lowKey: string): boolean {
  return (
    URL_OR_ACTION_KEYS.has(lowKey) ||
    lowKey.endsWith('url') ||
    lowKey.endsWith('href') ||
    lowKey.endsWith('src') ||
    lowKey.endsWith('action')
  );
}

export interface A2uiComponentRecord {
  id: string;
  type: AllowedA2uiComponentName;
  props: Record<string, unknown>;
}

export interface A2uiSecurityRejection {
  code: string;
  message: string;
  componentId?: string;
  componentType?: string;
}

export interface A2uiValidationResult {
  valid: boolean;
  surfaceId: string;
  rootId: string;
  components: Map<string, A2uiComponentRecord>;
  dataModel: Record<string, unknown>;
  rejections: A2uiSecurityRejection[];
}

function scanValueForSecurity(
  value: unknown,
  path: string,
  rejections: A2uiSecurityRejection[],
  inDataModel = false,
  strictField = false,
): void {
  if (typeof value === 'string') {
    const patterns = inDataModel && !strictField ? RAW_HTML_PATTERNS : XSS_PATTERNS;
    for (const pattern of patterns) {
      if (pattern.test(value)) {
        rejections.push({
          code: 'A2UI_XSS_PAYLOAD_REJECTED',
          message: `Blocked XSS/injection pattern (${pattern.source}) at ${path}.`,
        });
        return;
      }
    }
    return;
  }

  if (Array.isArray(value)) {
    value.forEach((item, idx) =>
      scanValueForSecurity(item, `${path}[${idx}]`, rejections, inDataModel, strictField),
    );
    return;
  }

  if (value && typeof value === 'object') {
    const rec = value as Record<string, unknown>;
    if (
      inDataModel &&
      typeof rec.key === 'string' &&
      (FORBIDDEN_KEYS.has(rec.key.toLowerCase()) || /^on[a-z]/i.test(rec.key))
    ) {
      rejections.push({
        code: 'A2UI_FORBIDDEN_KEY',
        message: `Blocked forbidden dataModelUpdate key "${rec.key}" at ${path}.`,
      });
    }
    const entryKeyIsUrl =
      inDataModel &&
      typeof rec.key === 'string' &&
      isUrlOrActionKey(rec.key.toLowerCase());
    for (const key of Object.keys(rec)) {
      const low = key.toLowerCase();
      if (FORBIDDEN_KEYS.has(low) || /^on[a-z]/.test(low)) {
        rejections.push({
          code: 'A2UI_FORBIDDEN_KEY',
          message: `Blocked forbidden property key "${key}" at ${path}.`,
        });
      }
      const desc = Object.getOwnPropertyDescriptor(value, key);
      if (desc) {
        const childInDm = inDataModel || low === 'datamodelupdate';
        const childStrict =
          low === 'surfaceupdate'
            ? true
            : inDataModel &&
                (low === 'valuestring' || low === 'value' || low === 'valuemap' || low === 'contents')
              ? entryKeyIsUrl || strictField
              : strictField || isUrlOrActionKey(low);
        scanValueForSecurity(desc.value, `${path}.${key}`, rejections, childInDm, childStrict);
      }
    }
  }
}

function isSafeGeneralUrl(raw: string): boolean {
  const compact = raw.toLowerCase().replace(/[\s\x00-\x1f\x7f]+/g, '');
  if (compact.startsWith('\\') || compact.startsWith('/\\') || compact.startsWith('//')) {
    return false;
  }
  if (!compact || compact.startsWith('/') || compact.startsWith('#') || compact.startsWith('?')) {
    return true;
  }
  const delimMatch = compact.search(/[\/\\?#]/);
  const head = delimMatch === -1 ? compact : compact.slice(0, delimMatch);
  const colonIdx = head.indexOf(':');
  if (colonIdx !== -1) {
    const scheme = head.slice(0, colonIdx);
    return scheme === 'http' || scheme === 'https';
  }
  return true;
}

export function sanitizeImageSrc(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  for (const pattern of XSS_PATTERNS) {
    if (pattern.test(trimmed)) return null;
  }
  if (/^https?:\/\//i.test(trimmed)) return trimmed;
  if (/^data:image\/(?:png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=]+$/i.test(trimmed)) {
    return trimmed;
  }
  return null;
}

function applyDataModelEntries(
  target: Record<string, unknown>,
  contents: unknown[],
): void {
  for (const item of contents) {
    if (!item || typeof item !== 'object') continue;
    const entry = item as Record<string, unknown>;
    const key = typeof entry.key === 'string' ? entry.key : '';
    if (!key || FORBIDDEN_KEYS.has(key.toLowerCase())) continue;

    if (typeof entry.valueString === 'string') {
      target[key] = entry.valueString;
    } else if (typeof entry.valueNumber === 'number') {
      target[key] = entry.valueNumber;
    } else if (typeof entry.valueBoolean === 'boolean') {
      target[key] = entry.valueBoolean;
    } else if (Array.isArray(entry.valueMap)) {
      const nested: Record<string, unknown> = {};
      applyDataModelEntries(nested, entry.valueMap);
      target[key] = nested;
    } else if ('value' in entry) {
      target[key] = entry.value;
    }
  }
}

export function resolveA2uiBinding(
  raw: unknown,
  dataModel: Record<string, unknown>,
): string {
  if (typeof raw === 'string') return raw;
  if (raw && typeof raw === 'object') {
    const obj = raw as Record<string, unknown>;
    if (typeof obj.literalString === 'string') return obj.literalString;
    if (typeof obj.path === 'string') {
      const parts = obj.path.split('/').filter(Boolean);
      let cursor: unknown = dataModel;
      for (const part of parts) {
        if (
          cursor &&
          typeof cursor === 'object' &&
          Object.prototype.hasOwnProperty.call(cursor, part)
        ) {
          cursor = (cursor as Record<string, unknown>)[part];
        } else {
          return obj.path;
        }
      }
      return typeof cursor === 'string' || typeof cursor === 'number' || typeof cursor === 'boolean'
        ? String(cursor)
        : JSON.stringify(cursor ?? '');
    }
  }
  return '';
}

export function validateA2uiSurfaceMessages(messages: unknown): A2uiValidationResult {
  const rejections: A2uiSecurityRejection[] = [];
  const components = new Map<string, A2uiComponentRecord>();
  const dataModel: Record<string, unknown> = {};
  let surfaceId = 'athena-surface-1';
  let rootId = 'root';

  if (!Array.isArray(messages) || messages.length === 0) {
    rejections.push({
      code: 'A2UI_EMPTY_SURFACE',
      message: 'A2UI payload must be a non-empty array of surface messages.',
    });
    return { valid: false, surfaceId, rootId, components, dataModel, rejections };
  }

  scanValueForSecurity(messages, 'messages', rejections);

  for (let i = 0; i < messages.length; i += 1) {
    const msg = messages[i];
    if (!msg || typeof msg !== 'object' || Array.isArray(msg)) {
      rejections.push({
        code: 'A2UI_INVALID_MESSAGE',
        message: `Message at index ${i} must be a plain JSON object.`,
      });
      continue;
    }
    const obj = msg as Record<string, unknown>;
    const begin = (obj.beginRendering ?? obj.BeginRendering) as Record<string, unknown> | undefined;
    if (begin && typeof begin === 'object') {
      if (typeof begin.surfaceId === 'string') surfaceId = begin.surfaceId;
      if (typeof begin.root === 'string') rootId = begin.root;
    }

    const update = (obj.surfaceUpdate ?? obj.SurfaceUpdate) as Record<string, unknown> | undefined;
    if (update && typeof update === 'object') {
      if (typeof update.surfaceId === 'string') surfaceId = update.surfaceId;
      const list = Array.isArray(update.components) ? update.components : [];
      for (const rawComp of list) {
        if (!rawComp || typeof rawComp !== 'object') continue;
        const compObj = rawComp as Record<string, unknown>;
        const id = typeof compObj.id === 'string' ? compObj.id : '';
        const compMap =
          compObj.component && typeof compObj.component === 'object'
            ? (compObj.component as Record<string, unknown>)
            : null;
        if (!id || !compMap) {
          rejections.push({
            code: 'A2UI_MALFORMED_COMPONENT',
            message: 'Component entry missing valid string id or component map.',
          });
          continue;
        }
        const entries = Object.entries(compMap);
        if (entries.length !== 1) {
          rejections.push({
            code: 'A2UI_AMBIGUOUS_COMPONENT',
            message: `Component "${id}" must define exactly one allowlisted widget key.`,
            componentId: id,
          });
          continue;
        }
        const [compType, compProps] = entries[0];
        if (!ALLOWED_A2UI_COMPONENTS.has(compType as AllowedA2uiComponentName)) {
          rejections.push({
            code: 'A2UI_BLOCKED_COMPONENT',
            message: `Rejected non-allowlisted component "${compType}" on "${id}".`,
            componentId: id,
            componentType: compType,
          });
          continue;
        }
        const propsObj =
          compProps && typeof compProps === 'object' && !Array.isArray(compProps)
            ? (compProps as Record<string, unknown>)
            : {};
        components.set(id, {
          id,
          type: compType as AllowedA2uiComponentName,
          props: propsObj,
        });
      }
    }

    const dm = (obj.dataModelUpdate ?? obj.DataModelUpdate) as Record<string, unknown> | undefined;
    if (dm && typeof dm === 'object' && Array.isArray(dm.contents)) {
      applyDataModelEntries(dataModel, dm.contents);
    }
  }

  // Post-pass: validate all bound URL/action props and Image sources once all dataModelUpdate messages are applied
  for (const [id, comp] of Array.from(components.entries())) {
    for (const [propKey, propVal] of Object.entries(comp.props)) {
      if (!isUrlOrActionKey(propKey.toLowerCase())) continue;
      const resolved = resolveA2uiBinding(propVal, dataModel);
      const lowKey = propKey.toLowerCase();
      const isImageSrc = comp.type === 'Image' && (lowKey === 'url' || lowKey === 'src');
      if (
        resolved &&
        (XSS_PATTERNS.some((pat) => pat.test(resolved)) || (!isImageSrc && !isSafeGeneralUrl(resolved)))
      ) {
        components.delete(id);
        rejections.push({
          code: 'A2UI_XSS_PAYLOAD_REJECTED',
          message: `Blocked unsafe resolved "${propKey}" binding on "${id}".`,
          componentId: id,
          componentType: comp.type,
        });
        break;
      }
    }
    if (comp.type !== 'Image' || !components.has(id)) continue;
    const rawUrl = resolveA2uiBinding(comp.props.url ?? comp.props.src, dataModel);
    if (rawUrl && !sanitizeImageSrc(rawUrl)) {
      components.delete(id);
      rejections.push({
        code: 'A2UI_UNSAFE_IMAGE_URL',
        message: `Blocked unsafe resolved Image URL on "${id}".`,
        componentId: id,
        componentType: 'Image',
      });
    }
  }

  return {
    valid: rejections.length === 0 && components.size > 0,
    surfaceId,
    rootId,
    components,
    dataModel,
    rejections,
  };
}
