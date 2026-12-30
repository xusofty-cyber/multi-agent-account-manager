const CLOSED_BLOCK_CACHE_MAX = 800;
const closedBlockHtmlCache = new Map<string, string>();

function hashBlockFast(s: string): number {
  let h = 2166136261;
  for (let i = 0; i < s.length; i += 1) {
    h ^= s.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

function splitMarkdownBlocks(content: string): { closed: string[]; active: string } {
  const lines = content.split("\n");
  const blocks: string[] = [];
  let buf: string[] = [];
  let inFence = false;
  let fenceChar = "";
  let fenceLen = 0;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const trimmed = line.trimStart();
    if (!inFence) {
      const openMatch = trimmed.match(/^(`{3,}|~{3,})/);
      if (openMatch) {
        inFence = true;
        fenceChar = openMatch[1][0];
        fenceLen = openMatch[1].length;
        buf.push(line);
        continue;
      }
    } else {
      const closeMatch = trimmed.match(/^(`{3,}|~{3,})\s*$/);
      if (closeMatch && closeMatch[1][0] === fenceChar && closeMatch[1].length >= fenceLen) {
        inFence = false;
        fenceChar = "";
        fenceLen = 0;
        buf.push(line);
        continue;
      }
    }
    if (!inFence && line.trim() === "" && buf.length > 0) {
      blocks.push(buf.join("\n"));
      buf = [];
      continue;
    }
    buf.push(line);
  }

  return {
    closed: blocks,
    active: buf.join("\n"),
  };
}

export function renderStreamingMarkdownBlocks(
  msgId: string,
  content: string,
  memberAliases: string[],
  renderChunk: (text: string, aliases: string[]) => string
): string {
  if (!content) return "";
  const { closed, active } = splitMarkdownBlocks(content);
  if (closed.length === 0) {
    return renderChunk(content, memberAliases);
  }
  const aliasesKey = memberAliases.join(",");
  const parts: string[] = [];
  for (let i = 0; i < closed.length; i += 1) {
    const blk = closed[i];
    const key = `${msgId}\0${blk.length}\0${hashBlockFast(blk)}\0${aliasesKey}`;
    const cached = closedBlockHtmlCache.get(key);
    if (cached !== undefined) {
      closedBlockHtmlCache.delete(key);
      closedBlockHtmlCache.set(key, cached);
      parts.push(cached);
    } else {
      const rendered = renderChunk(blk, memberAliases);
      closedBlockHtmlCache.set(key, rendered);
      if (closedBlockHtmlCache.size > CLOSED_BLOCK_CACHE_MAX) {
        const oldest = closedBlockHtmlCache.keys().next().value;
        if (oldest !== undefined) closedBlockHtmlCache.delete(oldest);
      }
      parts.push(rendered);
    }
  }
  if (active.trim().length > 0) {
    parts.push(renderChunk(active, memberAliases));
  }
  return parts.join("");
}
