// Zero-CDN pure-JS 3D geometry parsers (.glb, .gltf, .stl, .obj) and minimal mat4 math.
(function () {
  "use strict";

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

  function parseSTL(buffer) {
    if (buffer.byteLength >= 84) {
      const view = new DataView(buffer);
      const triCount = view.getUint32(80, true);
      if (triCount > 0 && 84 + triCount * 50 === buffer.byteLength) {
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

  function parseASCIISTL(text) {
    const pos = [], nrm = [], verts = [];
    for (const raw of text.split(/\r?\n/)) {
      const line = raw.trim();
      if (!line.startsWith("vertex")) continue;
      const parts = line.split(/\s+/);
      if (parts.length < 4) continue;
      verts.push(parseFloat(parts[1]), parseFloat(parts[2]), parseFloat(parts[3]));
      if (verts.length === 9) {
        const n = computeFaceNormal(
          verts[0], verts[1], verts[2],
          verts[3], verts[4], verts[5],
          verts[6], verts[7], verts[8]
        );
        pos.push(...verts);
        nrm.push(n[0], n[1], n[2], n[0], n[1], n[2], n[0], n[1], n[2]);
        verts.length = 0;
      }
    }
    if (pos.length === 0) throw new Error("STL contains no triangles");
    return { positions: new Float32Array(pos), normals: new Float32Array(nrm) };
  }

  function parseOBJ(text) {
    const verts = [], vnorms = [], pos = [], nrm = [];
    const resolve = (raw, total) => {
      const idx = parseInt(raw, 10);
      if (Number.isNaN(idx) || idx === 0) return -1;
      return idx > 0 ? idx - 1 : total + idx;
    };
    for (const raw of text.split(/\r?\n/)) {
      const line = raw.trim();
      if (!line || line.startsWith("#")) continue;
      const parts = line.split(/\s+/);
      if (parts[0] === "v" && parts.length >= 4) {
        verts.push(parseFloat(parts[1]), parseFloat(parts[2]), parseFloat(parts[3]));
      } else if (parts[0] === "vn" && parts.length >= 4) {
        vnorms.push(parseFloat(parts[1]), parseFloat(parts[2]), parseFloat(parts[3]));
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
    }
    if (pos.length === 0) throw new Error("OBJ contains no renderable faces");
    return { positions: new Float32Array(pos), normals: new Float32Array(nrm) };
  }

  function decodeDataURI(uri) {
    const comma = uri.indexOf(",");
    if (comma < 0) throw new Error("Malformed data URI in glTF buffer");
    const meta = uri.slice(5, comma);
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
    const bv = gltf.bufferViews[acc.bufferView];
    const buf = buffers[bv.buffer || 0];
    if (!buf) return null;
    const compSizes = { 5120: 1, 5121: 1, 5122: 2, 5123: 2, 5125: 4, 5126: 4 };
    const typeCounts = { SCALAR: 1, VEC2: 2, VEC3: 3, VEC4: 4 };
    const compSize = compSizes[acc.componentType];
    const numComp = typeCounts[acc.type];
    if (!compSize || !numComp) return null;
    const start = (bv.byteOffset || 0) + (acc.byteOffset || 0);
    const stride = bv.byteStride || compSize * numComp;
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
      if (!b.uri) {
        if (idx === 0 && glbBin) return glbBin;
        throw new Error("glTF buffer missing embedded data");
      }
      if (!b.uri.startsWith("data:")) {
        throw new Error("External glTF buffer URIs are blocked by zero-CDN policy");
      }
      return decodeDataURI(b.uri);
    });
    const pos = [], nrm = [];
    const emitMesh = (meshIndex, worldMat) => {
      const mesh = gltf.meshes && gltf.meshes[meshIndex];
      if (!mesh || !mesh.primitives) return;
      for (const prim of mesh.primitives) {
        if (prim.mode !== undefined && prim.mode !== 4) continue;
        if (!prim.attributes || prim.attributes.POSITION === undefined) continue;
        const pData = readAccessor(gltf, buffers, prim.attributes.POSITION);
        if (!pData) continue;
        const idxData = prim.indices !== undefined ? readAccessor(gltf, buffers, prim.indices) : null;
        const count = idxData ? idxData.length : pData.length / 3;
        for (let i = 0; i + 2 < count; i += 3) {
          const i0 = (idxData ? idxData[i] : i) * 3;
          const i1 = (idxData ? idxData[i + 1] : i + 1) * 3;
          const i2 = (idxData ? idxData[i + 2] : i + 2) * 3;
          const a = transformPoint(worldMat, pData[i0], pData[i0 + 1], pData[i0 + 2]);
          const b = transformPoint(worldMat, pData[i1], pData[i1 + 1], pData[i1 + 2]);
          const c = transformPoint(worldMat, pData[i2], pData[i2 + 1], pData[i2 + 2]);
          const fn = computeFaceNormal(a[0], a[1], a[2], b[0], b[1], b[2], c[0], c[1], c[2]);
          pos.push(a[0], a[1], a[2], b[0], b[1], b[2], c[0], c[1], c[2]);
          nrm.push(fn[0], fn[1], fn[2], fn[0], fn[1], fn[2], fn[0], fn[1], fn[2]);
        }
      }
    };
    const walkNode = (nodeIdx, parentMat) => {
      const node = gltf.nodes && gltf.nodes[nodeIdx];
      if (!node) return;
      const local = node.matrix && node.matrix.length === 16
        ? new Float32Array(node.matrix)
        : mat4FromTRS(node.translation || [0, 0, 0], node.rotation || [0, 0, 0, 1], node.scale || [1, 1, 1]);
      const world = mat4Multiply(parentMat, local);
      if (node.mesh !== undefined) emitMesh(node.mesh, world);
      if (node.children) for (const child of node.children) walkNode(child, world);
    };
    const scene = gltf.scenes && gltf.scenes[gltf.scene || 0];
    if (scene && scene.nodes && scene.nodes.length > 0) {
      for (const n of scene.nodes) walkNode(n, mat4Identity());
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
