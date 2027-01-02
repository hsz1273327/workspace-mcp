// Zero-CDN pure-JS 3D geometry parsers (.glb, .gltf, .stl, .obj) and minimal mat4 math.
(function () {
  "use strict";

  const MAX_LINES = 2000000;
  const MAX_VERTICES = 1500000;
  const MAX_TRIANGLES = 500000;
  const MAX_NODE_DEPTH = 64;
  const MAX_NODE_VISITS = 4096;

  function mat4Identity() {
    return new Float32Array([1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 1]);
  }

  function mat4Multiply(a, b) {
    const out = new Float32Array(16);
    for (let c = 0; c < 4; c++) {
      for (let r = 0; r < 4; r++) {
        out[c * 4 + r] =
          a[r] * b[c * 4] +
          a[4 + r] * b[c * 4 + 1] +
          a[8 + r] * b[c * 4 + 2] +
          a[12 + r] * b[c * 4 + 3];
      }
    }
    return out;
  }

  function mat4FromTRS(t, q, s) {
    const x = q[0], y = q[1], z = q[2], w = q[3];
    const x2 = x + x, y2 = y + y, z2 = z + z;
    const xx = x * x2, xy = x * y2, xz = x * z2;
    const yy = y * y2, yz = y * z2, zz = z * z2;
    const wx = w * x2, wy = w * y2, wz = w * z2;
    return new Float32Array([
      (1 - (yy + zz)) * s[0], (xy + wz) * s[0], (xz - wy) * s[0], 0,
      (xy - wz) * s[1], (1 - (xx + zz)) * s[1], (yz + wx) * s[1], 0,
      (xz + wy) * s[2], (yz - wx) * s[2], (1 - (xx + yy)) * s[2], 0,
      t[0], t[1], t[2], 1,
    ]);
  }

  function mat4Perspective(fovRad, aspect, near, far) {
    const f = 1.0 / Math.tan(fovRad / 2);
    const nf = 1 / (near - far);
    const out = new Float32Array(16);
    out[0] = f / aspect;
    out[5] = f;
    out[10] = (far + near) * nf;
    out[11] = -1;
    out[14] = 2 * far * near * nf;
    return out;
  }

  function mat4LookAt(eye, target, up) {
    let zx = eye[0] - target[0], zy = eye[1] - target[1], zz = eye[2] - target[2];
    let len = Math.hypot(zx, zy, zz) || 1;
    zx /= len; zy /= len; zz /= len;
    let xx = up[1] * zz - up[2] * zy;
    let xy = up[2] * zx - up[0] * zz;
    let xz = up[0] * zy - up[1] * zx;
    len = Math.hypot(xx, xy, xz) || 1;
    xx /= len; xy /= len; xz /= len;
    const yx = zy * xz - zz * xy;
    const yy = zz * xx - zx * xz;
    const yz = zx * xy - zy * xx;
    return new Float32Array([
      xx, yx, zx, 0,
      xy, yy, zy, 0,
      xz, yz, zz, 0,
      -(xx * eye[0] + xy * eye[1] + xz * eye[2]),
      -(yx * eye[0] + yy * eye[1] + yz * eye[2]),
      -(zx * eye[0] + zy * eye[1] + zz * eye[2]),
      1,
    ]);
  }

  function transformPoint(m, x, y, z) {
    return [
      m[0] * x + m[4] * y + m[8] * z + m[12],
      m[1] * x + m[5] * y + m[9] * z + m[13],
      m[2] * x + m[6] * y + m[10] * z + m[14],
    ];
  }

  function computeFaceNormal(ax, ay, az, bx, by, bz, cx, cy, cz) {
    const ux = bx - ax, uy = by - ay, uz = bz - az;
    const vx = cx - ax, vy = cy - ay, vz = cz - az;
    let nx = uy * vz - uz * vy;
    let ny = uz * vx - ux * vz;
    let nz = ux * vy - uy * vx;
    const len = Math.hypot(nx, ny, nz);
    return len > 1e-8 ? [nx / len, ny / len, nz / len] : [0, 1, 0];
  }

  // Why: Incremental indexOf line scanning avoids allocating a multi-million-element
  // array via text.split(/\r?\n/) on newline-heavy untrusted STL/OBJ payloads.
  function forEachLine(text, cb) {
    let start = 0;
    let lines = 0;
    const n = text.length;
    while (start <= n) {
      if (++lines > MAX_LINES) throw new Error("3D model exceeds maximum line limit");
      const end = text.indexOf("\n", start);
      const slice = end < 0 ? text.slice(start) : text.slice(start, end);
      cb(slice);
      if (end < 0) break;
      start = end + 1;
    }
  }

  function parseSTL(buffer) {
    if (buffer.byteLength >= 84) {
      const view = new DataView(buffer);
      const triCount = view.getUint32(80, true);
      if (84 + triCount * 50 === buffer.byteLength) {
        if (triCount === 0) throw new Error("Binary STL contains zero triangles");
        if (triCount > MAX_TRIANGLES) throw new Error("Binary STL exceeds triangle limit");
        const positions = new Float32Array(triCount * 9);
        const normals = new Float32Array(triCount * 9);
        let offset = 84;
        for (let i = 0; i < triCount; i++) {
          let nx = view.getFloat32(offset, true);
          let ny = view.getFloat32(offset + 4, true);
          let nz = view.getFloat32(offset + 8, true);
          const ax = view.getFloat32(offset + 12, true);
          const ay = view.getFloat32(offset + 16, true);
          const az = view.getFloat32(offset + 20, true);
          const bx = view.getFloat32(offset + 24, true);
          const by = view.getFloat32(offset + 28, true);
          const bz = view.getFloat32(offset + 32, true);
          const cx = view.getFloat32(offset + 36, true);
          const cy = view.getFloat32(offset + 40, true);
          const cz = view.getFloat32(offset + 44, true);
          offset += 50;
          if (Math.hypot(nx, ny, nz) < 1e-6) {
            const n = computeFaceNormal(ax, ay, az, bx, by, bz, cx, cy, cz);
            nx = n[0]; ny = n[1]; nz = n[2];
          }
          const base = i * 9;
          positions.set([ax, ay, az, bx, by, bz, cx, cy, cz], base);
          normals.set([nx, ny, nz, nx, ny, nz, nx, ny, nz], base);
        }
        return { positions, normals };
      }
    }
    return parseASCIISTL(new TextDecoder("utf-8").decode(buffer));
  }

  function parseFiniteFloat(raw, label) {
    const v = Number(raw);
    if (!Number.isFinite(v)) throw new Error("Invalid non-finite coordinate in " + label);
    return v;
  }

  function parseASCIISTL(text) {
    const pos = [], nrm = [], verts = [];
    let triangles = 0;
    forEachLine(text, (raw) => {
      const line = raw.trim();
      if (line.length < 7 || line.slice(0, 6).toLowerCase() !== "vertex") return;
      const parts = line.split(/\s+/);
      if (parts.length < 4 || parts[0].toLowerCase() !== "vertex") return;
      verts.push(
        parseFiniteFloat(parts[1], "ASCII STL"),
        parseFiniteFloat(parts[2], "ASCII STL"),
        parseFiniteFloat(parts[3], "ASCII STL")
      );
      if (verts.length === 9) {
        if (++triangles > MAX_TRIANGLES) throw new Error("ASCII STL exceeds triangle limit");
        const n = computeFaceNormal(
          verts[0], verts[1], verts[2],
          verts[3], verts[4], verts[5],
          verts[6], verts[7], verts[8]
        );
        pos.push(...verts);
        nrm.push(n[0], n[1], n[2], n[0], n[1], n[2], n[0], n[1], n[2]);
        verts.length = 0;
      }
    });
    if (pos.length === 0) throw new Error("STL contains no triangles");
    return { positions: new Float32Array(pos), normals: new Float32Array(nrm) };
  }

  function parseOBJ(text) {
    const verts = [], vnorms = [], pos = [], nrm = [];
    let triangles = 0;
    const resolve = (raw, total) => {
      const idx = parseInt(raw, 10);
      if (Number.isNaN(idx) || idx === 0) return -1;
      return idx > 0 ? idx - 1 : total + idx;
    };
    forEachLine(text, (raw) => {
      const line = raw.trim();
      if (!line || line[0] === "#") return;
      const parts = line.split(/\s+/);
      if (parts[0] === "v" && parts.length >= 4) {
        if (verts.length / 3 >= MAX_VERTICES) throw new Error("OBJ exceeds vertex limit");
        verts.push(
          parseFiniteFloat(parts[1], "OBJ vertex"),
          parseFiniteFloat(parts[2], "OBJ vertex"),
          parseFiniteFloat(parts[3], "OBJ vertex")
        );
      } else if (parts[0] === "vn" && parts.length >= 4) {
        if (vnorms.length / 3 >= MAX_VERTICES) throw new Error("OBJ exceeds normal limit");
        vnorms.push(
          parseFiniteFloat(parts[1], "OBJ normal"),
          parseFiniteFloat(parts[2], "OBJ normal"),
          parseFiniteFloat(parts[3], "OBJ normal")
        );
      } else if (parts[0] === "f" && parts.length >= 4) {
        const vCount = verts.length / 3, nCount = vnorms.length / 3;
        const face = [];
        for (let k = 1; k < parts.length; k++) {
          const segs = parts[k].split("/");
          const vi = resolve(segs[0], vCount);
          const ni = segs.length >= 3 && segs[2] ? resolve(segs[2], nCount) : -1;
          if (vi >= 0 && vi < vCount) face.push([vi, ni]);
        }
        for (let t = 1; t + 1 < face.length; t++) {
          if (++triangles > MAX_TRIANGLES) throw new Error("OBJ exceeds triangle limit");
          const tri = [face[0], face[t], face[t + 1]];
          const p0 = tri[0][0] * 3, p1 = tri[1][0] * 3, p2 = tri[2][0] * 3;
          const fn = computeFaceNormal(
            verts[p0], verts[p0 + 1], verts[p0 + 2],
            verts[p1], verts[p1 + 1], verts[p1 + 2],
            verts[p2], verts[p2 + 1], verts[p2 + 2]
          );
          for (const [vIdx, nIdx] of tri) {
            pos.push(verts[vIdx * 3], verts[vIdx * 3 + 1], verts[vIdx * 3 + 2]);
            if (nIdx >= 0 && nIdx < nCount) {
              nrm.push(vnorms[nIdx * 3], vnorms[nIdx * 3 + 1], vnorms[nIdx * 3 + 2]);
            } else {
              nrm.push(fn[0], fn[1], fn[2]);
            }
          }
        }
      }
    });
    if (pos.length === 0) throw new Error("OBJ contains no renderable faces");
    return { positions: new Float32Array(pos), normals: new Float32Array(nrm) };
  }

  function decodeDataURI(rawURI) {
    const uri = String(rawURI || "").trim();
    if (!uri.toLowerCase().startsWith("data:")) {
      throw new Error("External glTF buffer URIs are blocked by zero-CDN policy");
    }
    const comma = uri.indexOf(",");
    if (comma < 0) throw new Error("Malformed data URI in glTF buffer");
    const meta = uri.slice(5, comma).toLowerCase();
    const payload = uri.slice(comma + 1);
    if (meta.includes(";base64")) {
      const bin = atob(payload);
      const out = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
      return out.buffer;
    }
    return new TextEncoder().encode(decodeURIComponent(payload)).buffer;
  }

  function readAccessor(gltf, buffers, accIndex) {
    const acc = gltf.accessors && gltf.accessors[accIndex];
    if (!acc || acc.bufferView === undefined) return null;
    if (!Number.isInteger(acc.count) || acc.count < 0 || acc.count > MAX_VERTICES) {
      throw new Error("glTF accessor count out of safe bounds");
    }
    const bv = gltf.bufferViews && gltf.bufferViews[acc.bufferView];
    if (!bv) throw new Error("glTF accessor references missing bufferView");
    const buf = buffers[bv.buffer || 0];
    if (!buf) throw new Error("glTF bufferView references missing buffer");
    const compSizes = { 5120: 1, 5121: 1, 5122: 2, 5123: 2, 5125: 4, 5126: 4 };
    const typeCounts = { SCALAR: 1, VEC2: 2, VEC3: 3, VEC4: 4 };
    const compSize = compSizes[acc.componentType];
    const numComp = typeCounts[acc.type];
    if (!compSize || !numComp) return null;
    const elemBytes = compSize * numComp;
    const bvOffset = bv.byteOffset || 0;
    const accOffset = acc.byteOffset || 0;
    const stride = bv.byteStride || elemBytes;
    if (bvOffset < 0 || accOffset < 0 || stride < elemBytes) {
      throw new Error("glTF accessor offset/stride invalid");
    }
    const start = bvOffset + accOffset;
    // Why: Validate exact buffer bounds before allocating Float32Array so untrusted glTF
    // metadata cannot trigger giant allocations or DataView out-of-bounds crashes.
    const requiredEnd = acc.count === 0 ? start : start + (acc.count - 1) * stride + elemBytes;
    if (requiredEnd > buf.byteLength) {
      throw new Error("glTF accessor exceeds buffer bounds");
    }
    const dv = new DataView(buf);
    const out = new Float32Array(acc.count * numComp);
    for (let i = 0; i < acc.count; i++) {
      const base = start + i * stride;
      for (let c = 0; c < numComp; c++) {
        const off = base + c * compSize;
        if (acc.componentType === 5126) out[i * numComp + c] = dv.getFloat32(off, true);
        else if (acc.componentType === 5125) out[i * numComp + c] = dv.getUint32(off, true);
        else if (acc.componentType === 5123) out[i * numComp + c] = dv.getUint16(off, true);
        else if (acc.componentType === 5121) out[i * numComp + c] = dv.getUint8(off);
        else if (acc.componentType === 5122) out[i * numComp + c] = dv.getInt16(off, true);
        else if (acc.componentType === 5120) out[i * numComp + c] = dv.getInt8(off);
      }
    }
    return out;
  }

  function parseGLTFObject(gltf, glbBin) {
    const buffers = (gltf.buffers || []).map((b, idx) => {
      const uri = b && typeof b.uri === "string" ? b.uri.trim() : "";
      if (!uri) {
        if (idx === 0 && glbBin) return glbBin;
        throw new Error("glTF buffer missing embedded data URI");
      }
      return decodeDataURI(uri);
    });
    const pos = [], nrm = [];
    let triangles = 0;
    const emitMesh = (meshIndex, worldMat) => {
      const mesh = gltf.meshes && gltf.meshes[meshIndex];
      if (!mesh || !mesh.primitives) return;
      for (const prim of mesh.primitives) {
        if (prim.mode !== undefined && prim.mode !== 4) continue;
        if (!prim.attributes || prim.attributes.POSITION === undefined) continue;
        const pData = readAccessor(gltf, buffers, prim.attributes.POSITION);
        if (!pData) continue;
        const vCount = pData.length / 3;
        const idxData = prim.indices !== undefined ? readAccessor(gltf, buffers, prim.indices) : null;
        const count = idxData ? idxData.length : vCount;
        for (let i = 0; i + 2 < count; i += 3) {
          if (++triangles > MAX_TRIANGLES) throw new Error("glTF/GLB exceeds triangle limit");
          const vi0 = idxData ? idxData[i] : i;
          const vi1 = idxData ? idxData[i + 1] : i + 1;
          const vi2 = idxData ? idxData[i + 2] : i + 2;
          if (vi0 < 0 || vi1 < 0 || vi2 < 0 || vi0 >= vCount || vi1 >= vCount || vi2 >= vCount) {
            throw new Error("glTF primitive vertex index out of bounds");
          }
          const a = transformPoint(worldMat, pData[vi0 * 3], pData[vi0 * 3 + 1], pData[vi0 * 3 + 2]);
          const b = transformPoint(worldMat, pData[vi1 * 3], pData[vi1 * 3 + 1], pData[vi1 * 3 + 2]);
          const c = transformPoint(worldMat, pData[vi2 * 3], pData[vi2 * 3 + 1], pData[vi2 * 3 + 2]);
          const fn = computeFaceNormal(a[0], a[1], a[2], b[0], b[1], b[2], c[0], c[1], c[2]);
          pos.push(a[0], a[1], a[2], b[0], b[1], b[2], c[0], c[1], c[2]);
          nrm.push(fn[0], fn[1], fn[2], fn[0], fn[1], fn[2], fn[0], fn[1], fn[2]);
        }
      }
    };
    // Why: Track active path (cycle detection), recursion depth, and total visits to block
    // cyclic or DAG-bomb node hierarchies from freezing or OOMing the browser tab.
    let totalVisits = 0;
    const visiting = new Set();
    const walkNode = (nodeIdx, parentMat, depth) => {
      if (depth > MAX_NODE_DEPTH) throw new Error("glTF node hierarchy exceeds max depth");
      if (++totalVisits > MAX_NODE_VISITS) throw new Error("glTF node traversal exceeds visit limit");
      if (visiting.has(nodeIdx)) throw new Error("glTF node hierarchy contains a cycle");
      const node = gltf.nodes && gltf.nodes[nodeIdx];
      if (!node) return;
      visiting.add(nodeIdx);
      const local = node.matrix && node.matrix.length === 16
        ? new Float32Array(node.matrix)
        : mat4FromTRS(node.translation || [0, 0, 0], node.rotation || [0, 0, 0, 1], node.scale || [1, 1, 1]);
      const world = mat4Multiply(parentMat, local);
      if (node.mesh !== undefined) emitMesh(node.mesh, world);
      if (node.children) for (const child of node.children) walkNode(child, world, depth + 1);
      visiting.delete(nodeIdx);
    };
    const scene = gltf.scenes && gltf.scenes[gltf.scene || 0];
    if (scene && scene.nodes && scene.nodes.length > 0) {
      for (const n of scene.nodes) walkNode(n, mat4Identity(), 0);
    } else if (gltf.meshes) {
      for (let m = 0; m < gltf.meshes.length; m++) emitMesh(m, mat4Identity());
    }
    if (pos.length === 0) throw new Error("glTF/GLB contains no triangle primitives");
    return { positions: new Float32Array(pos), normals: new Float32Array(nrm) };
  }

  function parseGLB(buffer) {
    if (buffer.byteLength < 20) throw new Error("GLB file is truncated");
    const view = new DataView(buffer);
    if (view.getUint32(0, true) !== 0x46546c67) throw new Error("Invalid GLB magic header");
    if (view.getUint32(4, true) !== 2) throw new Error("Only glTF 2.0 GLB is supported");
    let offset = 12, gltf = null, binBuf = null;
    while (offset + 8 <= buffer.byteLength) {
      const chunkLen = view.getUint32(offset, true);
      const chunkType = view.getUint32(offset + 4, true);
      offset += 8;
      if (offset + chunkLen > buffer.byteLength) throw new Error("GLB chunk exceeds file length");
      if (chunkType === 0x4e4f534a && !gltf) {
        gltf = JSON.parse(new TextDecoder("utf-8").decode(new Uint8Array(buffer, offset, chunkLen)));
      } else if (chunkType === 0x004e4942 && !binBuf) {
        binBuf = buffer.slice(offset, offset + chunkLen);
      }
      offset += chunkLen;
    }
    if (!gltf) throw new Error("GLB missing JSON chunk");
    return parseGLTFObject(gltf, binBuf);
  }

  function normalizeMesh(mesh) {
    const p = mesh.positions;
    let minX = Infinity, minY = Infinity, minZ = Infinity;
    let maxX = -Infinity, maxY = -Infinity, maxZ = -Infinity;
    for (let i = 0; i < p.length; i += 3) {
      const x = p[i], y = p[i + 1], z = p[i + 2];
      if (x < minX) minX = x; if (x > maxX) maxX = x;
      if (y < minY) minY = y; if (y > maxY) maxY = y;
      if (z < minZ) minZ = z; if (z > maxZ) maxZ = z;
    }
    const cx = (minX + maxX) * 0.5, cy = (minY + maxY) * 0.5, cz = (minZ + maxZ) * 0.5;
    const dx = maxX - minX, dy = maxY - minY, dz = maxZ - minZ;
    const scale = 2.0 / (Math.max(dx, dy, dz) || 1.0);
    for (let i = 0; i < p.length; i += 3) {
      p[i] = (p[i] - cx) * scale;
      p[i + 1] = (p[i + 1] - cy) * scale;
      p[i + 2] = (p[i + 2] - cz) * scale;
    }
    return { dx, dy, dz, triangles: p.length / 9, vertices: p.length / 3 };
  }

  window.WorkspaceMCP3DParsers = {
    mat4Multiply,
    mat4Perspective,
    mat4LookAt,
    parseSTL,
    parseOBJ,
    parseGLB,
    parseGLTF: (text) => parseGLTFObject(JSON.parse(text), null),
    normalizeMesh,
  };
})();
