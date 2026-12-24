/* Draws the network map with Cytoscape.js from what map.html has in data-map. */
"use strict";

(() => {
  const box = document.getElementById("map");
  if (!box || typeof cytoscape === "undefined") return;
  const drawn = JSON.parse(box.dataset.map);
  const chosen = document.getElementById("map-chosen");
  const buttons = document.getElementById("map-buttons");
  const hint = chosen.textContent;
  const names = new Map(drawn.nodes.map((node) => [node.id, node.name]));
  const short = (words) => (words.length > 28 ? `${words.slice(0, 27)}…` : words);

  const elements = [
    ...drawn.nodes.map((node) => {
      const label = `${short(node.name)}\n${node.type}`;
      const longest = Math.max(...label.split("\n").map((line) => line.length));
      return {
        data: { id: node.id, label, width: Math.max(100, longest * 8 + 24) },
        classes: node.url ? "" : "stranger",
      };
    }),
    ...drawn.lines.map((line, number) => ({
      data: {
        id: `line${number}`,
        source: line.from,
        target: line.to,
        from: line.from_port,
        to: line.to_port,
        fromAt: 52,
        toAt: 52,
      },
      classes: line.how,
    })),
  ];

  // The colours of the page, which follow its theme.
  function look() {
    const css = getComputedStyle(document.documentElement);
    const colour = (name) => css.getPropertyValue(`--${name}`).trim();
    const font = getComputedStyle(document.body).fontFamily;
    return [
      {
        selector: "node",
        style: {
          shape: "round-rectangle",
          width: "data(width)",
          height: 48,
          "background-color": colour("panel"),
          "border-width": 1.5,
          "border-color": colour("text-3"),
          label: "data(label)",
          color: colour("text"),
          "font-family": font,
          "font-size": 14,
          "text-wrap": "wrap",
          "text-valign": "center",
          "text-halign": "center",
          "line-height": 1.25,
        },
      },
      {
        selector: "node.stranger",
        style: { "border-style": "dashed", color: colour("text-3"), "background-color": colour("bg") },
      },
      {
        selector: "edge",
        style: {
          width: 2,
          "line-color": colour("text-3"),
          "curve-style": "bezier",
          "control-point-step-size": 70,
          "source-label": "data(from)",
          "target-label": "data(to)",
          "source-text-offset": "data(fromAt)",
          "target-text-offset": "data(toAt)",
          color: colour("text-2"),
          "font-family": font,
          "font-size": 12,
          "text-background-color": colour("panel"),
          "text-background-opacity": 1,
          "text-background-padding": 2,
          "min-zoomed-font-size": 6,
        },
      },
      { selector: "edge.suggested", style: { "line-style": "dashed", "line-color": colour("warn") } },
      { selector: ".faint", style: { opacity: 0.25 } },
      { selector: "node.chosen", style: { "border-color": colour("accent"), "border-width": 3 } },
      { selector: "edge.near", style: { "line-color": colour("accent"), width: 3 } },
    ];
  }

  // From a circle rather than from chance, so the same network looks the same every time.
  const map = cytoscape({
    container: box,
    elements,
    style: look(),
    layout: { name: "circle" },
    minZoom: 0.1,
    maxZoom: 3,
  });
  map
    .layout({
      name: "cose",
      animate: false,
      randomize: false,
      nodeDimensionsIncludeLabels: true,
      idealEdgeLength: () => 210,
      nodeRepulsion: () => 900000,
      nodeOverlap: 30,
      componentSpacing: 90,
      numIter: 2000,
      padding: 30,
    })
    .run();
  // The layout comes out about as wide as high. The box is wider, so use its sides.
  const size = map.nodes().boundingBox();
  const wider = Math.min(3, Math.max(1, (map.width() / map.height()) * (size.h / size.w)));
  map.nodes().positions((node) => ({
    x: node.position("x") * Math.sqrt(wider),
    y: node.position("y") / Math.sqrt(wider),
  }));

  // Points along a line, each with how far it is from the start.
  function along(edge) {
    const start = edge.sourceEndpoint();
    const end = edge.targetEndpoint();
    const bend = edge.controlPoints()?.[0] ?? { x: (start.x + end.x) / 2, y: (start.y + end.y) / 2 };
    const points = [{ ...start, far: 0 }];
    for (let step = 1; step <= 40; step += 1) {
      const t = step / 40;
      const at = (axis) =>
        (1 - t) ** 2 * start[axis] + 2 * t * (1 - t) * bend[axis] + t ** 2 * end[axis];
      const last = points[points.length - 1];
      const point = { x: at("x"), y: at("y") };
      points.push({ ...point, far: last.far + Math.hypot(point.x - last.x, point.y - last.y) });
    }
    return points;
  }

  // Port names stand on their line, as near to their device as they can without covering a
  // device, another port name or another cable of that device. Where all is taken, they go
  // where they cover the least.
  const pen = document.createElement("canvas").getContext("2d");
  function placePorts() {
    pen.font = `12px ${getComputedStyle(document.body).fontFamily}`;
    const taken = map.nodes().map((node) => {
      const [x, y] = [node.position("x"), node.position("y")];
      const [w, h] = [node.width() / 2 + 4, node.height() / 2 + 4];
      return { x1: x - w, x2: x + w, y1: y - h, y2: y + h };
    });
    const covered = (box) =>
      taken.reduce((sum, other) => {
        const w = Math.min(box.x2, other.x2) - Math.max(box.x1, other.x1);
        const h = Math.min(box.y2, other.y2) - Math.max(box.y1, other.y1);
        return w > 0 && h > 0 ? sum + w * h : sum;
      }, 0);
    const places = [];
    const paths = new Map(map.edges().map((edge) => [edge.id(), along(edge)]));
    // A name on a name is worse than a line through one.
    const crossed = (box, others) =>
      others.reduce(
        (sum, points) =>
          sum +
          points.filter((at) => at.x > box.x1 && at.x < box.x2 && at.y > box.y1 && at.y < box.y2)
            .length *
            15,
        0,
      );
    map.edges().forEach((edge) => {
      const points = paths.get(edge.id());
      const length = points[points.length - 1].far;
      for (const [words, key, fromEnd] of [
        [edge.data("from"), "fromAt", false],
        [edge.data("to"), "toAt", true],
      ]) {
        if (!words) continue;
        const w = pen.measureText(words).width / 2 + 4;
        const device = fromEnd ? edge.target() : edge.source();
        const others = device
          .connectedEdges()
          .filter((other) => other.id() !== edge.id())
          .map((other) => paths.get(other.id()));
        let best = null;
        for (const point of points) {
          const far = fromEnd ? length - point.far : point.far;
          // On its own side of the line, so that it is plain which end it belongs to.
          if (far > length * 0.6) continue;
          const box = { x1: point.x - w, x2: point.x + w, y1: point.y - 10, y2: point.y + 10 };
          const covers = 10 * covered(box) + crossed(box, others);
          if (!best || covers < best.covers || (covers === best.covers && far < best.far)) {
            best = { far, covers, box };
          }
        }
        taken.push(best.box);
        places.push([edge, key, best.far]);
      }
    });
    map.batch(() => places.forEach(([edge, key, far]) => edge.data(key, far)));
  }
  placePorts();
  map.on("dragfree", "node", placePorts);

  const showAll = () => {
    map.fit(undefined, 30);
    if (map.zoom() > 1.2) {
      map.zoom(1.2);
      map.center();
    }
  };
  showAll();

  function choose(node) {
    map.elements().removeClass("faint chosen near");
    chosen.replaceChildren();
    if (!node) {
      chosen.textContent = hint;
      return;
    }
    const about = drawn.nodes.find((one) => one.id === node.id());
    map.elements().not(node.closedNeighborhood()).addClass("faint");
    node.addClass("chosen");
    node.connectedEdges().addClass("near");
    const title = document.createElement(about.url ? "a" : "strong");
    if (about.url) title.href = about.url;
    title.textContent = about.name;
    const cables = drawn.lines
      .filter((line) => line.from === about.id || line.to === about.id)
      .map((line) => {
        const [mine, other, port] =
          line.from === about.id
            ? [line.from_port, line.to, line.to_port]
            : [line.to_port, line.from, line.from_port];
        const there = names.get(other) + (port ? ` (${port})` : "");
        return `${mine ? `${mine} to ` : ""}${there}${line.how === "suggested" ? ", suggested" : ""}`;
      });
    chosen.append(title, `, ${about.type}: ${cables.join("; ")}`);
  }

  map.on("tap", (event) => {
    choose(event.target === map || !event.target.isNode() ? null : event.target);
  });
  buttons.hidden = false;
  buttons.addEventListener("click", (event) => {
    const what = event.target.dataset.map;
    const middle = { x: map.width() / 2, y: map.height() / 2 };
    if (what === "fit") showAll();
    else if (what) map.zoom({ level: map.zoom() * (what === "in" ? 1.3 : 1 / 1.3), renderedPosition: middle });
  });

  // From the page of a device: /map#a12
  function fromAddress() {
    const node = map.getElementById(location.hash.slice(1));
    if (node.nonempty()) {
      choose(node);
      map.center(node);
    } else if (location.hash.startsWith("#a")) {
      chosen.textContent = "That device is not on the map: nothing is known about how it is connected.";
    }
  }
  fromAddress();
  window.addEventListener("hashchange", fromAddress);
  matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => map.style(look()));
})();
