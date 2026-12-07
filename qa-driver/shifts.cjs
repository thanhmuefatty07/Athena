(function () {
  'use strict';

  const CLS_TARGET = 0.05;
  const MAX_ELEMENTS_TO_SCAN = 5000;
  const MAX_OFFENDERS = 20;

  function computeClsFromEntries(entries) {
    if (!Array.isArray(entries)) {
      return {
        cls: 0,
        clsTarget: CLS_TARGET,
        clsPass: true,
        totalShiftEntries: 0,
        countedShiftEntries: 0,
      };
    }

    let cls = 0;
    let counted = 0;
    for (let i = 0; i < entries.length; i += 1) {
      const entry = entries[i];
      if (!entry || entry.hadRecentInput) {
        continue;
      }
      const val = Number(entry.value);
      if (Number.isFinite(val) && val > 0) {
        cls += val;
        counted += 1;
      }
    }

    const roundedCls = Number(cls.toFixed(6));
    return {
      cls: roundedCls,
      clsTarget: CLS_TARGET,
      clsPass: roundedCls <= CLS_TARGET,
      totalShiftEntries: entries.length,
      countedShiftEntries: counted,
    };
  }

  function buildSelector(el) {
    if (!el || !el.tagName) {
      return '';
    }
    const tag = String(el.tagName).toLowerCase();
    const id = el.id ? '#' + String(el.id).trim() : '';
    const rawClass = typeof el.className === 'string' ? el.className.trim() : '';
    const classes = rawClass
      ? '.' + rawClass.split(/\s+/).slice(0, 3).join('.')
      : '';
    return tag + id + classes;
  }

  function detectHorizontalOverflow(doc, win) {
    if (!doc) {
      return {
        clientWidth: 0,
        scrollWidth: 0,
        overflowPx: 0,
        hasOverflow: false,
        offenders: [],
      };
    }

    const docEl = doc.documentElement;
    const body = doc.body;
    const clientWidth =
      (docEl && Number(docEl.clientWidth)) ||
      (win && Number(win.innerWidth)) ||
      0;
    const docScroll = docEl ? Number(docEl.scrollWidth) || 0 : 0;
    const bodyScroll = body ? Number(body.scrollWidth) || 0 : 0;
    const scrollWidth = Math.max(clientWidth, docScroll, bodyScroll);
    const overflowPx = Math.max(0, Math.round(scrollWidth - clientWidth));
    const hasOverflow = overflowPx > 0;

    const offenders = [];
    if (clientWidth > 0 && typeof doc.querySelectorAll === 'function') {
      const nodes = doc.querySelectorAll('*');
      const limit = Math.min(nodes.length, MAX_ELEMENTS_TO_SCAN);
      for (let i = 0; i < limit; i += 1) {
        const el = nodes[i];
        if (!el || !el.tagName) {
          continue;
        }
        const tag = String(el.tagName).toUpperCase();
        if (tag === 'HTML' || tag === 'HEAD' || tag === 'SCRIPT' || tag === 'STYLE') {
          continue;
        }
        const rect =
          typeof el.getBoundingClientRect === 'function'
            ? el.getBoundingClientRect()
            : { right: 0, width: 0, height: 0 };
        const elScrollWidth = Number(el.scrollWidth) || 0;
        const rectRight = Number(rect.right) || 0;
        const rectOverflow = Math.max(0, rectRight - clientWidth);
        const scrollOverflow = Math.max(0, elScrollWidth - clientWidth);
        const maxElOverflow = Math.max(rectOverflow, scrollOverflow);
        if (maxElOverflow > 0.5 && (tag !== 'BODY' || offenders.length === 0)) {
          offenders.push({
            tag: tag.toLowerCase(),
            id: el.id ? String(el.id) : '',
            className: typeof el.className === 'string' ? el.className.trim() : '',
            selector: buildSelector(el),
            clientWidth,
            elementScrollWidth: Math.round(elScrollWidth),
            rectRight: Number(rectRight.toFixed(2)),
            overflowPx: Math.round(maxElOverflow),
          });
        }
      }
    }

    offenders.sort((a, b) => b.overflowPx - a.overflowPx);
    const topOffenders = offenders.slice(0, MAX_OFFENDERS);

    return {
      clientWidth,
      scrollWidth,
      overflowPx,
      hasOverflow,
      offenders: topOffenders,
    };
  }

  function collectBrowserMetrics(waitMs) {
    const settleMs = typeof waitMs === 'number' && waitMs >= 0 ? waitMs : 60;
    const doc = typeof document !== 'undefined' ? document : null;
    const win = typeof window !== 'undefined' ? window : null;

    const finish = (entries) => {
      const clsReport = computeClsFromEntries(entries);
      const overflowReport = detectHorizontalOverflow(doc, win);
      const viewportWidth =
        (win && Number(win.innerWidth)) || overflowReport.clientWidth || 0;
      const viewportHeight = (win && Number(win.innerHeight)) || 0;
      const devicePixelRatio = (win && Number(win.devicePixelRatio)) || 1;
      return {
        cls: clsReport.cls,
        clsTarget: clsReport.clsTarget,
        clsPass: clsReport.clsPass,
        totalShiftEntries: clsReport.totalShiftEntries,
        countedShiftEntries: clsReport.countedShiftEntries,
        viewportWidth,
        viewportHeight,
        devicePixelRatio,
        clientWidth: overflowReport.clientWidth,
        scrollWidth: overflowReport.scrollWidth,
        overflowPx: overflowReport.overflowPx,
        hasOverflow: overflowReport.hasOverflow,
        offenders: overflowReport.offenders,
      };
    };

    if (typeof PerformanceObserver === 'undefined') {
      return Promise.resolve(finish([]));
    }

    return new Promise((resolve) => {
      const collected = [];
      let observer = null;
      try {
        observer = new PerformanceObserver((list) => {
          const items = list.getEntries();
          for (let i = 0; i < items.length; i += 1) {
            collected.push({
              value: items[i].value,
              hadRecentInput: Boolean(items[i].hadRecentInput),
              startTime: items[i].startTime,
            });
          }
        });
        observer.observe({ type: 'layout-shift', buffered: true });
      } catch (_err) {
        resolve(finish(collected));
        return;
      }

      setTimeout(() => {
        try {
          if (observer && typeof observer.takeRecords === 'function') {
            const extra = observer.takeRecords();
            for (let i = 0; i < extra.length; i += 1) {
              collected.push({
                value: extra[i].value,
                hadRecentInput: Boolean(extra[i].hadRecentInput),
                startTime: extra[i].startTime,
              });
            }
          }
          if (observer) {
            observer.disconnect();
          }
        } catch (_err) {
          // Ignore disconnect errors during page teardown.
        }
        resolve(finish(collected));
      }, settleMs);
    });
  }

  const api = {
    CLS_TARGET,
    computeClsFromEntries,
    detectHorizontalOverflow,
    collectBrowserMetrics,
  };

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = api;
    return api;
  }

  return collectBrowserMetrics();
})();
