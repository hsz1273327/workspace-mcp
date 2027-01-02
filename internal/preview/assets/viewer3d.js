// Zero-CDN embedded WebGL 3D model viewer runtime.
(function () {
  "use strict";

  const P = window.WorkspaceMCP3DParsers;
  const root = document.getElementById("viewer-root");
  const canvas = document.getElementById("gl-canvas");
  const overlay = document.getElementById("status-overlay");
  const statusCard = document.getElementById("status-card");
  const statsEl = document.getElementById("mesh-stats");
  const btnReset = document.getElementById("btn-reset");
  const btnWire = document.getElementById("btn-wireframe");
  const btnSpin = document.getElementById("btn-autorotate");

  if (!P || !root || !canvas) return;

  function showStatus(msg, isError) {
    if (!overlay || !statusCard) return;
    statusCard.textContent = msg;
    statusCard.classList.toggle("error", Boolean(isError));
    overlay.classList.remove("hidden");
  }

  function hideStatus() {
    if (overlay) overlay.classList.add("hidden");
  }

  function buildProgram(gl) {
    const vsSrc =
      "attribute vec3 aPos; attribute vec3 aNrm; uniform mat4 uMVP;" +
      "varying vec3 vNrm;" +
      "void main(){ vNrm = aNrm; gl_Position = uMVP * vec4(aPos, 1.0); }";
    const fsSrc =
      "precision mediump float; varying vec3 vNrm; uniform int uWire;" +
      "void main(){" +
      "  if(uWire == 1){ gl_FragColor = vec4(0.38, 0.78, 0.98, 1.0); return; }" +
      "  vec3 n = normalize(vNrm);" +
      "  float d1 = max(dot(n, normalize(vec3(0.5, 0.8, 0.6))), 0.0);" +
      "  float d2 = max(dot(n, normalize(vec3(-0.6, -0.3, -0.4))), 0.0) * 0.35;" +
      "  gl_FragColor = vec4(vec3(0.76, 0.84, 0.92) * (0.22 + d1 * 0.72 + d2), 1.0);" +
      "}";
    const compile = (type, src) => {
      const s = gl.createShader(type);
      gl.shaderSource(s, src);
      gl.compileShader(s);
      if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) {
        throw new Error("Shader compile error: " + gl.getShaderInfoLog(s));
      }
      return s;
    };
    const prog = gl.createProgram();
    gl.attachShader(prog, compile(gl.VERTEX_SHADER, vsSrc));
    gl.attachShader(prog, compile(gl.FRAGMENT_SHADER, fsSrc));
    gl.linkProgram(prog);
    gl.useProgram(prog);
    return prog;
  }

  // Why: Expand triangle list into explicit edge pairs (a-b, b-c, c-a) so wireframe
  // mode renders true triangle edges rather than cross-triangle vertex pairs.
  function buildWireframeEdges(positions) {
    const triCount = Math.floor(positions.length / 9);
    const out = new Float32Array(triCount * 18);
    for (let t = 0; t < triCount; t++) {
      const s = t * 9, d = t * 18;
      // edge 0-1
      out[d] = positions[s]; out[d + 1] = positions[s + 1]; out[d + 2] = positions[s + 2];
      out[d + 3] = positions[s + 3]; out[d + 4] = positions[s + 4]; out[d + 5] = positions[s + 5];
      // edge 1-2
      out[d + 6] = positions[s + 3]; out[d + 7] = positions[s + 4]; out[d + 8] = positions[s + 5];
      out[d + 9] = positions[s + 6]; out[d + 10] = positions[s + 7]; out[d + 11] = positions[s + 8];
      // edge 2-0
      out[d + 12] = positions[s + 6]; out[d + 13] = positions[s + 7]; out[d + 14] = positions[s + 8];
      out[d + 15] = positions[s]; out[d + 16] = positions[s + 1]; out[d + 17] = positions[s + 2];
    }
    return out;
  }

  function bindControls(cam, state) {
    let dragging = false, panMode = false, lastX = 0, lastY = 0;
    const resetCamera = () => {
      cam.yaw = 0.65; cam.pitch = 0.45; cam.dist = 3.4; cam.panX = 0; cam.panY = 0;
    };
    canvas.addEventListener("pointerdown", (e) => {
      dragging = true;
      panMode = e.button === 2 || e.shiftKey;
      lastX = e.clientX;
      lastY = e.clientY;
      canvas.classList.add("dragging");
      canvas.setPointerCapture(e.pointerId);
    });
    canvas.addEventListener("pointermove", (e) => {
      if (!dragging) return;
      const dx = e.clientX - lastX, dy = e.clientY - lastY;
      lastX = e.clientX; lastY = e.clientY;
      if (panMode) {
        cam.panX -= dx * 0.004 * cam.dist;
        cam.panY += dy * 0.004 * cam.dist;
      } else {
        cam.yaw -= dx * 0.008;
        cam.pitch = Math.max(-1.45, Math.min(1.45, cam.pitch + dy * 0.008));
      }
    });
    const stopDragging = () => {
      dragging = false;
      canvas.classList.remove("dragging");
    };
    canvas.addEventListener("pointerup", stopDragging);
    canvas.addEventListener("pointercancel", stopDragging);
    canvas.addEventListener("lostpointercapture", stopDragging);
    canvas.addEventListener("contextmenu", (e) => e.preventDefault());
    canvas.addEventListener("wheel", (e) => {
      e.preventDefault();
      cam.dist = Math.max(0.6, Math.min(18.0, cam.dist * (1 + e.deltaY * 0.0012)));
    }, { passive: false });
    if (btnReset) btnReset.addEventListener("click", resetCamera);
    if (btnWire) {
      btnWire.addEventListener("click", () => {
        state.wireframe = !state.wireframe;
        btnWire.setAttribute("aria-pressed", String(state.wireframe));
      });
    }
    if (btnSpin) {
      btnSpin.addEventListener("click", () => {
        state.autoRotate = !state.autoRotate;
        btnSpin.setAttribute("aria-pressed", String(state.autoRotate));
      });
    }
    return () => dragging;
  }

  function initRenderer(mesh) {
    const gl = canvas.getContext("webgl", { antialias: true, preserveDrawingBuffer: false });
    if (!gl) {
      showStatus("WebGL is unavailable in this browser. Use Download to inspect locally.", true);
      return;
    }
    const prog = buildProgram(gl);
    const aPos = gl.getAttribLocation(prog, "aPos");
    const aNrm = gl.getAttribLocation(prog, "aNrm");

    const posBuf = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, posBuf);
    gl.bufferData(gl.ARRAY_BUFFER, mesh.positions, gl.STATIC_DRAW);

    const nrmBuf = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, nrmBuf);
    gl.bufferData(gl.ARRAY_BUFFER, mesh.normals, gl.STATIC_DRAW);

    let wireBuf = null;
    let wireVertCount = 0;
    const ensureWireBuf = () => {
      if (wireBuf) return;
      const edges = buildWireframeEdges(mesh.positions);
      wireVertCount = edges.length / 3;
      wireBuf = gl.createBuffer();
      gl.bindBuffer(gl.ARRAY_BUFFER, wireBuf);
      gl.bufferData(gl.ARRAY_BUFFER, edges, gl.STATIC_DRAW);
    };

    const uMVP = gl.getUniformLocation(prog, "uMVP");
    const uWire = gl.getUniformLocation(prog, "uWire");
    const vertCount = mesh.positions.length / 3;
    const cam = { yaw: 0.65, pitch: 0.45, dist: 3.4, panX: 0, panY: 0 };
    const state = { wireframe: false, autoRotate: false };
    const isDragging = bindControls(cam, state);

    gl.enable(gl.DEPTH_TEST);
    gl.clearColor(0.043, 0.067, 0.125, 1.0);

    function frame() {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const w = Math.max(1, Math.floor(canvas.clientWidth * dpr));
      const h = Math.max(1, Math.floor(canvas.clientHeight * dpr));
      if (canvas.width !== w || canvas.height !== h) {
        canvas.width = w;
        canvas.height = h;
      }
      gl.viewport(0, 0, w, h);
      gl.clear(gl.COLOR_BUFFER_BIT | gl.DEPTH_BUFFER_BIT);
      if (state.autoRotate && !isDragging()) cam.yaw += 0.008;
      const ex = cam.panX + cam.dist * Math.cos(cam.pitch) * Math.sin(cam.yaw);
      const ey = cam.panY + cam.dist * Math.sin(cam.pitch);
      const ez = cam.dist * Math.cos(cam.pitch) * Math.cos(cam.yaw);
      const proj = P.mat4Perspective(Math.PI / 4, w / h, 0.05, 100.0);
      const view = P.mat4LookAt([ex, ey, ez], [cam.panX, cam.panY, 0], [0, 1, 0]);
      gl.uniformMatrix4fv(uMVP, false, P.mat4Multiply(proj, view));

      if (state.wireframe) {
        ensureWireBuf();
        gl.uniform1i(uWire, 1);
        gl.disableVertexAttribArray(aNrm);
        gl.bindBuffer(gl.ARRAY_BUFFER, wireBuf);
        gl.enableVertexAttribArray(aPos);
        gl.vertexAttribPointer(aPos, 3, gl.FLOAT, false, 0, 0);
        gl.drawArrays(gl.LINES, 0, wireVertCount);
      } else {
        gl.uniform1i(uWire, 0);
        gl.bindBuffer(gl.ARRAY_BUFFER, posBuf);
        gl.enableVertexAttribArray(aPos);
        gl.vertexAttribPointer(aPos, 3, gl.FLOAT, false, 0, 0);
        gl.bindBuffer(gl.ARRAY_BUFFER, nrmBuf);
        gl.enableVertexAttribArray(aNrm);
        gl.vertexAttribPointer(aNrm, 3, gl.FLOAT, false, 0, 0);
        gl.drawArrays(gl.TRIANGLES, 0, vertCount);
      }
      window.requestAnimationFrame(frame);
    }
    window.requestAnimationFrame(frame);
  }

  async function boot() {
    const modelUrl = root.dataset.modelUrl || "";
    const filename = (root.dataset.filename || "").toLowerCase();
    if (!modelUrl) {
      showStatus("Missing signed model URL.", true);
      return;
    }
    showStatus("Loading 3D model...", false);
    try {
      // Why: Sandboxed viewer runs under an opaque origin; omit credentials explicitly
      // so the CORS fetch matches the unsigned-credential ACAO: * response contract.
      const res = await fetch(modelUrl, { credentials: "omit" });
      if (!res.ok) throw new Error("Failed to fetch model (HTTP " + res.status + ")");
      const buf = await res.arrayBuffer();
      let mesh;
      if (filename.endsWith(".glb")) mesh = P.parseGLB(buf);
      else if (filename.endsWith(".gltf")) mesh = P.parseGLTF(new TextDecoder("utf-8").decode(buf));
      else if (filename.endsWith(".stl")) mesh = P.parseSTL(buf);
      else if (filename.endsWith(".obj")) mesh = P.parseOBJ(new TextDecoder("utf-8").decode(buf));
      else throw new Error("Unsupported 3D model format: " + filename);
      const info = P.normalizeMesh(mesh);
      if (statsEl) {
        statsEl.textContent =
          Math.round(info.triangles).toLocaleString() + " tris · " +
          Math.round(info.vertices).toLocaleString() + " verts · bbox " +
          info.dx.toFixed(2) + " × " + info.dy.toFixed(2) + " × " + info.dz.toFixed(2);
      }
      hideStatus();
      initRenderer(mesh);
    } catch (err) {
      showStatus("Unable to render 3D model: " + (err && err.message ? err.message : String(err)), true);
    }
  }

  boot();
})();
