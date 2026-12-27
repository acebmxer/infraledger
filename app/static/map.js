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
  // In the tree: what each device hangs from.
  const hangs = drawn.tree && new Map(drawn.tree.map(([key, under]) => [key, under]));
  const rows = new Map(drawn.tree?.map(([key, , row]) => [key, row]));
  const PICTURES = {
    "Access point": "access-point",
    Camera: "camera",
    Computer: "computer",
    Firewall: "firewall",
    NAS: "nas",
    PDU: "power",
    Printer: "printer",
    Router: "router",
    Server: "server",
    Switch: "switch",
    UPS: "power",
    "Virtual machine": "computer",
  };
  const short = (words) => (words.length > 28 ? `${words.slice(0, 27)}…` : words);
  const font = getComputedStyle(document.body).fontFamily;
  const pen = document.createElement("canvas").getContext("2d");
  pen.font = `12px ${font}`;

  // ---- clients ----

  // What is only here as a client stands in a block with the other clients of its device: in
  // columns, each with a line down on its left. A block is moved as one, and its place is the
  // middle of its upper side.
  const CLIENT = { width: 176, height: 38, across: 204, down: 48 };
  // From the line that is above all columns to the first client.
  const LANE = 26;
  const blocks = new Map();
  const clients = new Map();
  const on = new Map(drawn.nodes.filter((node) => node.on).map((node) => [node.id, node.on]));
  // They come in the order of the ports.
  drawn.lines.forEach((line, number) => {
    if (line.how !== "client" || on.get(line.to) !== line.from || clients.has(line.to)) return;
    if (!blocks.has(line.from)) blocks.set(line.from, { hub: line.from, inside: [], x: 0, y: 0 });
    const block = blocks.get(line.from);
    const port = line.from_port || (line.wireless ? "Wi-Fi" : "By cable");
    const client = { key: line.to, line: `line${number}`, port, block };
    block.inside.push(client);
    clients.set(line.to, client);
  });
  blocks.forEach((block) => {
    const columns = Math.ceil(Math.sqrt(block.inside.length / 4));
    const rows = Math.ceil(block.inside.length / columns);
    block.width = columns * CLIENT.across;
    block.height = rows * CLIENT.down - (CLIENT.down - CLIENT.height);
    block.inside.forEach((client, number) => {
      const column = Math.floor(number / rows);
      client.dx = (column + 1) * CLIENT.across - CLIENT.width / 2 - block.width / 2;
      client.dy = (number % rows) * CLIENT.down + CLIENT.height / 2;
    });
  });

  function fitting(words) {
    const fits = (some) => pen.measureText(some).width <= CLIENT.width - 16;
    if (fits(words)) return words;
    let end = words.length;
    while (end && !fits(`${words.slice(0, end)}…`)) end -= 1;
    return `${words.slice(0, end)}…`;
  }

  function clientElement(node) {
    const { port } = clients.get(node.id);
    const about = node.type === "Client" ? port : `${node.type} · ${port}`;
    const label = `${fitting(node.name)}\n${fitting(about)}`;
    return {
      data: { id: node.id, label, width: CLIENT.width, height: CLIENT.height },
      classes: node.type === "Client" ? "client stranger" : "client",
    };
  }

  const elements = [
    ...drawn.nodes.map((node) => {
      if (clients.has(node.id)) return clientElement(node);
      const racked = drawn.racked?.[node.id];
      const about = racked ? `${node.type} · ${racked}` : node.type;
      const label = `${short(node.name)}\n${about}`;
      const longest = Math.max(...label.split("\n").map((line) => line.length));
      return {
        data: {
          id: node.id,
          label,
          width: Math.max(100, longest * 8 + 24) + (hangs ? 40 : 0),
          height: 48,
          ...(hangs && { picture: `/static/devices/${PICTURES[node.type] ?? "device"}.svg` }),
        },
        classes: node.url ? "" : "stranger",
      };
    }),
    // A button under each device that others hang from, to fold them away.
    ...[...new Set(hangs ? [...hangs.values(), ...blocks.keys()] : [])]
      .filter((key) => key)
      .map((key) => ({
        data: { id: `fold ${key}`, of: key, label: "−", width: 22, height: 22 },
        classes: "fold",
        selectable: false,
        grabbable: false,
      })),
    ...drawn.lines.map((line, number) => {
      const id = `line${number}`;
      // The one to a client in a block, which has the port with its name.
      const inBlock = clients.get(line.to)?.line === id;
      return {
        data: {
          id,
          source: line.from,
          target: line.to,
          from: inBlock ? "" : line.from_port,
          to: line.to_port,
          fromAt: 52,
          toAt: 52,
        },
        classes: inBlock ? "client in-block" : line.how,
      };
    }),
  ];

  // The colours of the page, which follow its theme.
  function look() {
    const css = getComputedStyle(document.documentElement);
    const colour = (name) => css.getPropertyValue(`--${name}`).trim();
    return [
      {
        selector: "node",
        style: {
          shape: "round-rectangle",
          width: "data(width)",
          height: "data(height)",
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
      { selector: "node.client", style: { "font-size": 12, "border-width": 1 } },
      {
        selector: "node[picture]",
        style: {
          "background-image": "data(picture)",
          "background-width": 28,
          "background-height": 28,
          "background-position-x": 12,
          "text-margin-x": 20,
        },
      },
      {
        selector: "node.fold",
        style: {
          shape: "ellipse",
          "background-color": colour("accent"),
          "border-width": 0,
          color: colour("accent-text"),
          "font-weight": 600,
        },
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
      {
        selector: "edge.branch",
        style: {
          "curve-style": "round-segments",
          "segment-radii": 10,
          "edge-distances": "endpoints",
        },
      },
      {
        selector: "edge.around",
        style: { "curve-style": "unbundled-bezier", "control-point-weights": 0.5 },
      },
      { selector: "edge.client", style: { width: 1 } },
      { selector: "edge.suggested", style: { "line-style": "dashed", "line-color": colour("warn") } },
      { selector: ".folded", style: { display: "none" } },
      { selector: ".faint", style: { opacity: 0.25 } },
      { selector: "node.chosen", style: { "border-color": colour("accent"), "border-width": 3 } },
      { selector: "edge.near", style: { "line-color": colour("accent"), width: 3 } },
    ];
  }

  const map = cytoscape({
    container: box,
    elements,
    style: look(),
    layout: { name: "preset" },
    minZoom: 0.1,
    maxZoom: 3,
  });
  const devices = map.nodes().filter((node) => !node.hasClass("fold") && !clients.has(node.id()));

  // ---- the blocks of clients ----

  let placing = false;
  function placeBlock(block, x, y) {
    const hub = map.getElementById(block.hub).position();
    Object.assign(block, { x, y, fromHub: { x: x - hub.x, y: y - hub.y } });
    placing = true;
    block.inside.forEach(({ key, dx, dy }) => {
      map.getElementById(key).position({ x: x + dx, y: y + dy });
    });
    placing = false;
  }

  // All lines of a block leave the device as one, and part above its columns. When the
  // device is further down, that is below them.
  function routeBlock(block) {
    const hub = map.getElementById(block.hub);
    const at = hub.position();
    const above = hangs || at.y < block.y + block.height / 2;
    const lane = above ? block.y - LANE : block.y + block.height + LANE;
    const left = block.x - block.width / 2;
    // To the last column, unless that would be through the block, from a device beside it.
    const beside = above ? at.y > lane : at.y < lane;
    const right = left + block.width - (beside ? 0 : CLIENT.width + (CLIENT.across - CLIENT.width) / 2);
    const entry = { x: hangs ? at.x : Math.min(right, Math.max(left, at.x)), y: lane };
    // Where the line leaves the device: below it in a tree, or else on its way there.
    const begin = { x: at.x, y: at.y + hub.height() / 2 };
    if (!hangs) {
      const [dx, dy] = [entry.x - at.x, entry.y - at.y];
      const part = Math.min(
        1,
        hub.width() / 2 / Math.abs(dx || 1),
        hub.height() / 2 / Math.abs(dy || 1),
      );
      Object.assign(begin, { x: at.x + dx * part, y: at.y + dy * part });
    }
    const downs = new Set();
    block.inside.forEach((client) => {
      const end = { x: block.x + client.dx - CLIENT.width / 2, y: block.y + client.dy };
      const down = end.x - (CLIENT.across - CLIENT.width) / 2;
      downs.add(down);
      // Two corners in one place have no direction.
      const first = Math.abs(down - entry.x) < 1 ? { x: entry.x, y: lane - 1 } : entry;
      const line = map.getElementById(client.line);
      line.style({
        "curve-style": "segments",
        "edge-distances": "endpoints",
        "source-endpoint": `${begin.x - at.x}px ${begin.y - at.y}px`,
        "target-endpoint": `${-CLIENT.width / 2}px 0px`,
      });
      bend(line, begin, end, [first, { x: down, y: lane }, { x: down, y: end.y }]);
    });
    // For the names of ports, which should not be on these.
    const across = [entry.x, ...downs];
    block.paths = [
      [begin, entry, { x: Math.min(...across), y: lane }, { x: Math.max(...across), y: lane }],
      ...[...downs].map((x) => [
        { x, y: lane },
        { x, y: above ? block.y + block.height : block.y },
      ]),
    ];
  }

  // Cytoscape wants the corners of a line relative to its ends, so they are worked out again
  // whenever something moves.
  function bend(edge, first, last, corners) {
    const [dx, dy] = [last.x - first.x, last.y - first.y];
    const length = Math.hypot(dx, dy) || 1;
    const relative = corners.map(({ x, y }) => [
      ((x - first.x) * dx + (y - first.y) * dy) / length ** 2,
      ((y - first.y) * dx - (x - first.x) * dy) / length,
    ]);
    edge.style({
      "segment-weights": relative.map(([weight]) => weight).join(" "),
      "segment-distances": relative.map(([, distance]) => `${distance}px`).join(" "),
    });
  }

  // While the devices are arranged by cables, one thing of its size stands for each block.
  const placeOf = (block) => `clients ${block.hub}`;
  function standIns() {
    return map.add(
      [...blocks.values()].flatMap((block) => [
        {
          group: "nodes",
          data: { id: placeOf(block), label: "", width: block.width, height: block.height + 2 * LANE },
        },
        {
          group: "edges",
          data: { source: block.hub, target: placeOf(block), from: "", to: "", fromAt: 0, toAt: 0 },
        },
      ]),
    );
  }

  function takeTheirPlaces(standing) {
    blocks.forEach((block) => {
      const { x, y } = map.getElementById(placeOf(block)).position();
      placeBlock(block, x, y - block.height / 2);
    });
    standing.remove();
  }

  // ---- arranged by cables ----

  function byCables() {
    const standing = standIns();
    // In the order of the page: another one gives another drawing.
    const all = map.elements().filter((one) => !clients.has(one.id()) && !one.hasClass("in-block"));
    // From a circle rather than from chance, so the same network looks the same every time.
    all.layout({ name: "circle" }).run();
    all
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
    const size = all.nodes().boundingBox();
    const wider = Math.min(3, Math.max(1, (map.width() / map.height()) * (size.h / size.w)));
    // Blocks are too high to come nearer to what is above them.
    const lower = blocks.size ? 1 : Math.sqrt(wider);
    all.nodes().positions((node) => ({
      x: node.position("x") * Math.sqrt(wider),
      y: node.position("y") / lower,
    }));
    takeTheirPlaces(standing);
  }

  // What came since things were moved goes near what it is connected to, where there is room.
  function addNew(places) {
    const standing = standIns();
    const all = devices.union(standing.nodes());
    const put = all.filter((node) => places[node.id()]);
    put.positions((node) => {
      const [x, y] = places[node.id()];
      const block = blocks.get(node.id().replace("clients ", ""));
      return { x, y: devices.contains(node) ? y : y + block.height / 2 };
    });
    let there = put;
    // The devices first, so that a block does not take the room beside one.
    let waiting = devices.not(put).union(standing.nodes().not(put));
    const free = (node, at) =>
      there.every(
        (other) =>
          Math.abs(other.position("x") - at.x) > (other.width() + node.width()) / 2 + 40 ||
          Math.abs(other.position("y") - at.y) > (other.height() + node.height()) / 2 + 40,
      );
    while (waiting.nonempty()) {
      const near = waiting.filter((node) => node.neighborhood("node").intersection(there).nonempty());
      const node = (near.nonempty() ? near : waiting)[0];
      const beside = node.neighborhood("node").intersection(there);
      const size = there.boundingBox();
      const from = beside.nonempty()
        ? beside[0].position()
        : { x: (size.x1 + size.x2) / 2, y: size.y2 + 100 };
      let at = null;
      const nearest = beside.empty() || !devices.contains(node) ? 0 : 300;
      for (let far = nearest; !at; far += 70) {
        for (let turn = 0; turn < 16 && !at; turn += 1) {
          const angle = (turn * Math.PI) / 8;
          const spot = { x: from.x + far * Math.cos(angle), y: from.y + far * Math.sin(angle) };
          if (free(node, spot)) at = spot;
        }
      }
      node.position(at);
      there = there.union(node);
      waiting = waiting.not(node);
    }
    takeTheirPlaces(standing);
  }

  // ---- arranged as a tree ----

  const [LEVEL, DROP, FOLD] = [196, 78, 24];
  const below = new Map(drawn.nodes.map((node) => [node.id, []]));
  hangs?.forEach((from, key) => from && below.get(from).push(key));
  // How many hang from it, in however many steps.
  const count = (key) => below.get(key).reduce((sum, one) => sum + 1 + count(one), 0);
  const countAll = (key) =>
    below.get(key).reduce((sum, one) => sum + 1 + countAll(one), blocks.get(key)?.inside.length ?? 0);
  // The cables that the tree follows, each with the two ends and where it arrives.
  const branches = [];

  // Every cable comes down on a device in a place of its own, with the names of both its
  // ports there: the lines from one device start as one.
  function findBranches() {
    const slots = new Map();
    map.edges().forEach((edge) => {
      const [from, to] = [edge.source().id(), edge.target().id()];
      const [high, low] = hangs.get(to) === from ? [from, to] : [to, from];
      if (hangs.get(low) !== high) return;
      const words = [edge.data("from"), edge.data("to")];
      const wide = Math.max(14, ...words.map((one) => pen.measureText(one).width)) + 14;
      const mine = slots.get(low) ?? [];
      mine.push({ edge, high, low, wide, at: 0 });
      slots.set(low, mine);
      edge.addClass("branch");
    });
    slots.forEach((mine, key) => {
      const all = mine.reduce((sum, one) => sum + one.wide, 0);
      let left = -all / 2;
      mine.forEach((one) => {
        one.at = left + one.wide / 2;
        left += one.wide;
        branches.push(one);
      });
      const node = map.getElementById(key);
      node.data("width", Math.max(node.data("width"), all));
    });
  }

  function asTree() {
    findBranches();
    // From the ends to the top: how wide each is with all that hangs from it.
    const GAP = 36;
    const wide = new Map();
    const keys = [...hangs.keys()];
    const under = (key) =>
      below
        .get(key)
        .map((one) => wide.get(one))
        .concat(blocks.get(key)?.width ?? [])
        .reduce((sum, one) => sum + one + GAP, -GAP);
    [...keys].reverse().forEach((key) => {
      wide.set(key, Math.max(map.getElementById(key).data("width"), under(key)));
    });
    // And back down. Trees that no cable connects are beside each other while there is room.
    // What is in a rack is on the row that it has there, so that is never moved further down.
    let [left, top, bottom, most, racked] = [0, 0, 0, 1600, false];
    // The largest first. Those in racks keep the order of the racks.
    const size = (key) => (drawn.racked?.[key] ? Infinity : count(key));
    const roots = keys
      .filter((key) => !hangs.get(key))
      .map((key) => [key, size(key)])
      .sort(([, a], [, b]) => (a === b ? 0 : b - a))
      .map(([key]) => key);
    roots.forEach((root) => {
      const inRack = Boolean(drawn.racked?.[root]);
      if (left && !inRack && (racked || left + wide.get(root) > most)) {
        [left, top] = [0, bottom + 130];
      }
      racked = inRack;
      const waiting = [[root, left]];
      while (waiting.length) {
        const [key, from] = waiting.pop();
        const y = top + rows.get(key) * LEVEL;
        bottom = Math.max(bottom, y);
        map.getElementById(key).position({ x: from + wide.get(key) / 2, y });
        let next = from + (wide.get(key) - under(key)) / 2;
        below.get(key).forEach((one) => {
          waiting.push([one, next]);
          next += wide.get(one) + GAP;
        });
        const block = blocks.get(key);
        if (block) {
          // Its lines part where those of the devices beside it do.
          const under = y + map.getElementById(key).height() / 2 + LEVEL - 48 - DROP + LANE;
          placeBlock(block, next + block.width / 2, under);
          bottom = Math.max(bottom, under + block.height);
        }
      }
      left += wide.get(root) + 2 * GAP;
      most = Math.max(most, left);
    });
    // Cables beside the tree, such as the second way to a server.
    map
      .edges()
      .not(".branch")
      .filter((edge) => edge.source().position("y") === edge.target().position("y"))
      .addClass("around");
  }

  // Draws the lines that have corners.
  function route() {
    branches.forEach((branch) => {
      const { edge, high, low, at } = branch;
      const [upper, lower] = [map.getElementById(high), map.getElementById(low)];
      const begin = { x: upper.position("x"), y: upper.position("y") + upper.height() / 2 };
      const end = {
        x: lower.position("x") + at,
        y: lower.position("y") - lower.height() / 2,
      };
      // Right below the upper one, so that a long line goes down where nothing else is.
      const lane = Math.min(begin.y + LEVEL - 48 - DROP, end.y - DROP);
      // Two corners in one place have no direction.
      const step = Math.abs(end.x - begin.x) < 1 ? 1 : 0;
      const corners = [
        { x: begin.x, y: lane - step },
        { x: end.x, y: lane },
      ];
      branch.path = [begin, ...corners, end];
      const upward = edge.source().id() === low;
      if (upward) corners.reverse();
      const [out, down] = [`0px ${upper.height() / 2}px`, `${at}px ${-lower.height() / 2}px`];
      edge.style({
        "source-endpoint": upward ? down : out,
        "target-endpoint": upward ? out : down,
      });
      bend(edge, ...(upward ? [end, begin] : [begin, end]), corners);
      // The port of the upper device above that of the lower one.
      const far = Math.abs(lane - begin.y) + Math.abs(end.x - begin.x) + end.y - lane - 42;
      edge.data(upward ? { fromAt: 16, toAt: far } : { fromAt: far, toAt: 16 });
    });
    map.edges(".around").forEach((edge, number) => {
      const across = edge.target().position("x") - edge.source().position("x");
      const far = 110 + Math.abs(across) * 0.1 + 24 * (number % 4);
      edge.style("control-point-distances", `${across > 0 ? far : -far}px`);
    });
    map.nodes(".fold").positions((fold) => {
      const node = map.getElementById(fold.data("of"));
      return { x: node.position("x"), y: node.position("y") + node.height() / 2 + FOLD };
    });
    blocks.forEach(routeBlock);
  }

  // The devices of which the branch is folded away.
  const shut = new Set(drawn.folded);
  function fold() {
    const away = new Set();
    // Each comes after the one that it hangs from.
    hangs.forEach((from, key) => {
      if (shut.has(from) || away.has(from)) away.add(key);
    });
    clients.forEach(({ block: { hub } }, key) => {
      if (shut.has(hub) || away.has(hub)) away.add(key);
    });
    map.batch(() => {
      map.nodes().not(".fold").forEach((node) => node.toggleClass("folded", away.has(node.id())));
      map.nodes(".fold").forEach((one) => {
        const key = one.data("of");
        const label = shut.has(key) ? `+${countAll(key)}` : "−";
        one.data({ label, width: Math.max(22, label.length * 9 + 8) });
        one.toggleClass("folded", away.has(key));
      });
    });
  }

  // Shows a device that is in a branch that is folded away. That is not remembered.
  function unfold(key) {
    for (let up = clients.get(key)?.block.hub ?? hangs.get(key); up; up = hangs.get(up)) {
      shut.delete(up);
    }
    fold();
  }

  if (hangs) {
    asTree();
    // Only what was moved: the rest keeps following the cables and the racks.
    devices
      .filter((node) => drawn.places[node.id()])
      .positions((node) => ({ x: drawn.places[node.id()][0], y: drawn.places[node.id()][1] }));
    blocks.forEach((block) => {
      const hub = map.getElementById(block.hub).position();
      const [x, y] = drawn.places[placeOf(block)] ?? [
        hub.x + block.fromHub.x,
        hub.y + block.fromHub.y,
      ];
      placeBlock(block, x, y);
    });
    if (shut.size) fold();
  } else if (devices.some((node) => drawn.places[node.id()])) {
    addNew(drawn.places);
  } else {
    byCables();
  }
  route();

  // Clients go where their device goes, and one of them takes the others along.
  let waits = false;
  map.on("position", "node", ({ target }) => {
    if (placing || target.hasClass("fold")) return;
    const { x, y } = target.position();
    const client = clients.get(target.id());
    const block = client?.block ?? blocks.get(target.id());
    if (client) placeBlock(block, x - client.dx, y - client.dy);
    else if (block) placeBlock(block, x + block.fromHub.x, y + block.fromHub.y);
    if (waits || !(hangs || block)) return;
    // Once for all that move together.
    waits = true;
    requestAnimationFrame(() => {
      waits = false;
      route();
    });
  });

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

  // Points along a line with corners, close enough together that none passes a name unseen.
  function alongPath(path) {
    return path.slice(1).flatMap((end, number) => {
      const start = path[number];
      const steps = Math.ceil(Math.hypot(end.x - start.x, end.y - start.y) / 8) || 1;
      return Array.from({ length: steps }, (_, step) => ({
        x: start.x + ((end.x - start.x) * step) / steps,
        y: start.y + ((end.y - start.y) * step) / steps,
      }));
    });
  }

  // Port names stand on their line, as near to their device as they can without covering a
  // device, a button, another port name, another cable of that device or a line of the tree.
  // Where all is taken, they go where they cover the least.
  function placePorts() {
    // Those of the tree have their place already, and clients have theirs with their name.
    const edges = map.edges().not(".branch, .in-block");
    const taken = map.nodes().map((node) => {
      const [x, y] = [node.position("x"), node.position("y")];
      const [w, h] = [node.width() / 2 + 4, node.height() / 2 + 4];
      return { x1: x - w, x2: x + w, y1: y - h, y2: y + h };
    });
    branches.forEach(({ edge, path }) => {
      const { x, y } = path[path.length - 1];
      const w = Math.max(...["from", "to"].map((end) => pen.measureText(edge.data(end)).width)) / 2;
      taken.push({ x1: x - w - 4, x2: x + w + 4, y1: y - 52, y2: y - 6 });
    });
    const lines = branches
      .map(({ path }) => path)
      .concat([...blocks.values()].flatMap(({ paths }) => paths))
      .map(alongPath);
    const covered = (box) =>
      taken.reduce((sum, other) => {
        const w = Math.min(box.x2, other.x2) - Math.max(box.x1, other.x1);
        const h = Math.min(box.y2, other.y2) - Math.max(box.y1, other.y1);
        return w > 0 && h > 0 ? sum + w * h : sum;
      }, 0);
    const places = [];
    const paths = new Map(edges.map((edge) => [edge.id(), along(edge)]));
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
    edges.forEach((edge) => {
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
          .filter((other) => other.id() !== edge.id() && paths.has(other.id()))
          .map((other) => paths.get(other.id()))
          .concat(lines);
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

  // ---- what is moved stays there, and what is folded stays folded ----

  const again = document.getElementById("map-arrange-button");
  const forget = document.getElementById("map-arrange");
  let moved = map.collection();
  let sending = Promise.resolve();
  // The blocks that have a place of their own, and do not only follow their device.
  const apart = new Set([...blocks.values()].filter((block) => drawn.places[placeOf(block)]));

  // One after the other, so that the last one counts.
  function send(address, fields, failed) {
    sending = sending.then(async () => {
      const body = new URLSearchParams({
        csrf: forget.elements.csrf.value,
        layout: drawn.layout,
        ...fields,
      });
      try {
        // Goes on when the page is left at once. A browser allows that up to 64 KB.
        const keepalive = body.toString().length < 60000;
        const answer = await fetch(address, { method: "POST", body, keepalive, redirect: "error" });
        if (!answer.ok) throw new Error(answer.status);
        again.hidden = false;
      } catch {
        chosen.textContent = `${failed} could not be saved. Reload the page and try again.`;
      }
    });
  }

  function keep(nodes) {
    const places = {};
    const put = (key, { x, y }) => {
      places[key] = [Math.round(x), Math.round(y)];
    };
    nodes.forEach((node) => {
      const block = clients.get(node.id())?.block;
      if (block) apart.add(block);
    });
    // Arranged by cables, one more device would shift all that have no place yet.
    const all = hangs ? nodes.filter((node) => !clients.has(node.id())) : devices;
    all.forEach((node) => put(node.id(), node.position()));
    blocks.forEach((block) => {
      const went = block.inside.some(({ key }) => nodes.contains(map.getElementById(key)));
      const followed = apart.has(block) && nodes.contains(map.getElementById(block.hub));
      if (!hangs || went || followed) put(placeOf(block), block);
    });
    send("/map/places", { places: JSON.stringify(places) }, "The new place");
  }

  map.on("dragfree", "node", (event) => {
    // Several that are moved together each tell so.
    if (moved.empty()) {
      setTimeout(() => {
        const nodes = moved;
        moved = map.collection();
        route();
        placePorts();
        keep(nodes);
      });
    }
    moved = moved.union(event.target);
  });
  forget.addEventListener("submit", (event) => {
    const words = hangs
      ? "Forget where you moved the devices in this view, and open what is folded away?"
      : "Forget where you moved the devices in this view?";
    if (!confirm(words)) event.preventDefault();
  });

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
    map.elements().not(".fold").not(node.closedNeighborhood()).addClass("faint");
    node.addClass("chosen");
    node.connectedEdges().addClass("near");
    const title = document.createElement(about.url ? "a" : "strong");
    if (about.url) title.href = about.url;
    title.textContent = about.name;
    const cables = drawn.lines
      .filter((line) => line.from === about.id || line.to === about.id)
      // Of those that hang from it only how many, as there can be hundreds.
      .filter((line) => on.get(line.to) !== about.id)
      .map((line) => {
        const [mine, other, port] =
          line.from === about.id
            ? [line.from_port, line.to, line.to_port]
            : [line.to_port, line.from, line.from_port];
        const there = names.get(other) + (port ? ` (${port})` : "");
        const how = line.how === "suggested" ? ", suggested" : line.wireless ? ", by Wi-Fi" : "";
        return `${mine ? `${mine} to ` : ""}${there}${how}`;
      });
    const many = blocks.get(about.id)?.inside.length;
    if (many) cables.push(many === 1 ? "1 client" : `${many} clients`);
    const what = about.about ? `${about.type}, ${about.about}` : about.type;
    chosen.append(title, `, ${what}: ${cables.join("; ")}`);
  }

  map.on("tap", (event) => {
    if (event.target !== map && event.target.hasClass("fold")) {
      const key = event.target.data("of");
      if (!shut.delete(key)) shut.add(key);
      fold();
      send("/map/fold", { key, shut: shut.has(key) ? "yes" : "no" }, "What is folded away");
      return;
    }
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
      if (node.hasClass("folded")) unfold(node.id());
      choose(node);
      map.center(node);
    } else if (location.hash.startsWith("#a")) {
      const button = document.getElementById("map-clients-button");
      const off = button?.getAttribute("aria-pressed") === "false";
      chosen.textContent = `That device is not on the map: nothing is known about how it is connected.${
        off ? " If it is a client of UniFi, it is here with Clients on." : ""
      }`;
    }
  }
  fromAddress();
  window.addEventListener("hashchange", fromAddress);
  matchMedia("(prefers-color-scheme: dark)").addEventListener("change", () => map.style(look()));
})();
