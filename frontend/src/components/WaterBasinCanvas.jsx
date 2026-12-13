import React, { useEffect, useRef, useState } from 'react';

const VERTEX_SHADER = `
  attribute vec2 a_pos;
  varying vec2 v_screenUv;
  void main() {
    v_screenUv = vec2((a_pos.x + 1.0) * 0.5, 1.0 - (a_pos.y + 1.0) * 0.5);
    gl_Position = vec4(a_pos, 0.0, 1.0);
  }
`;

// GLSL 1.00 optical water-basin displacement + specular sunset/floodlight reflection shader.
// Only water interiors of the four circular clarifier basins are displaced; concrete rims,
// steel truss catwalk bridges, buildings, and sky remain stationary and sharp.
const FRAGMENT_SHADER = `
  precision highp float;

  uniform sampler2D u_tex;
  uniform vec2 u_resolution;
  uniform vec2 u_imgSize;
  uniform vec2 u_focusPoint;
  uniform float u_time;
  uniform float u_zoom;
  uniform float u_motionScale;
  varying vec2 v_screenUv;

  // Compute CSS object-fit: cover texture coordinates matching focusPoint + slow camera breath
  vec2 computeCoverUv(vec2 screenUv) {
    float viewAspect = u_resolution.x / max(u_resolution.y, 1.0);
    float imgAspect = u_imgSize.x / max(u_imgSize.y, 1.0);

    vec2 scale = vec2(1.0);
    if (viewAspect > imgAspect) {
      scale.y = imgAspect / viewAspect;
    } else {
      scale.x = viewAspect / imgAspect;
    }

    vec2 zoomed = (screenUv - u_focusPoint) / u_zoom + u_focusPoint;
    vec2 uv = (zoomed - u_focusPoint) * scale + u_focusPoint;
    return clamp(uv, 0.001, 0.999);
  }

  float ellipseSigned(vec2 uv, vec2 c, vec2 r) {
    vec2 d = (uv - c) / r;
    return 1.0 - dot(d, d);
  }

  // Distance to an oriented rectangle in (u, v) image space used to mask out steel truss catwalks
  float bridgeMask(vec2 uv, vec2 p0, vec2 p1, float halfThicknessV) {
    vec2 seg = p1 - p0;
    float len2 = dot(seg, seg);
    float t = clamp(dot(uv - p0, seg) / max(len2, 0.0001), 0.0, 1.0);
    // Do not exclude right on concrete edge; slightly inset along span
    vec2 proj = p0 + seg * t;
    float dv = abs(uv.y - proj.y);
    float du = abs(uv.x - proj.x);
    float dist = dv * 0.94 + du * 0.28;
    return smoothstep(halfThicknessV * 0.65, halfThicknessV * 1.15, dist);
  }

  float computeWaterMask(vec2 uv) {
    // 1. Main Foreground Clarifier Basin (right/bottom)
    float b1Outer = smoothstep(0.02, 0.14, ellipseSigned(uv, vec2(0.586, 0.763), vec2(0.286, 0.136)));
    float b1Hub = 1.0 - smoothstep(-0.08, 0.12, ellipseSigned(uv, vec2(0.578, 0.728), vec2(0.068, 0.036)));
    float b1Bridge = bridgeMask(uv, vec2(0.302, 0.752), vec2(0.715, 0.606), 0.032);
    float basin1 = b1Outer * b1Hub * b1Bridge;

    // 2. Midground Clarifier Basin (center)
    float b2Outer = smoothstep(0.03, 0.18, ellipseSigned(uv, vec2(0.391, 0.590), vec2(0.124, 0.047)));
    float b2Hub = 1.0 - smoothstep(-0.08, 0.14, ellipseSigned(uv, vec2(0.391, 0.578), vec2(0.032, 0.015)));
    float b2Bridge = bridgeMask(uv, vec2(0.264, 0.586), vec2(0.492, 0.548), 0.017);
    float basin2 = b2Outer * b2Hub * b2Bridge;

    // 3. Bottom-Left Partial Clarifier Basin
    float b3Outer = smoothstep(0.03, 0.16, ellipseSigned(uv, vec2(0.055, 0.790), vec2(0.160, 0.128)));
    float b3Bridge = bridgeMask(uv, vec2(0.000, 0.772), vec2(0.175, 0.678), 0.028);
    float basin3 = b3Outer * b3Bridge;

    // 4. Mid-Left Partial Clarifier Basin
    float b4Outer = smoothstep(0.04, 0.18, ellipseSigned(uv, vec2(0.085, 0.585), vec2(0.135, 0.044)));
    float b4Bridge = bridgeMask(uv, vec2(0.000, 0.585), vec2(0.210, 0.562), 0.013);
    float basin4 = b4Outer * b4Bridge;

    return clamp(max(max(basin1, basin2), max(basin3, basin4)), 0.0, 1.0);
  }

  // Natural oblique-perspective clarifier water heightfield combining multi-angle waves & subtle radial flow
  float waterHeight(vec2 uv, float t) {
    // Stretch vertically so ripples align with camera perspective across horizontal basin plane
    vec2 p = vec2(uv.x * 48.0, uv.y * 108.0);

    float w = 0.0;
    // Broad swell travelling gently diagonally
    w += 0.44 * sin(p.x * 0.65 + p.y * 0.92 - t * 1.35 + 0.6 * sin(p.x * 0.18 + t * 0.35));
    // Secondary cross-ripples from facility wind breeze
    w += 0.30 * sin(p.x * -1.05 + p.y * 1.45 - t * 1.85 + 0.5 * cos(p.y * 0.25));
    // Fine capillary surface texture
    w += 0.18 * sin(p.x * 2.10 + p.y * 2.95 + t * 2.35);
    w += 0.12 * cos(p.x * -2.65 + p.y * 2.40 - t * 2.10);

    // Gentle outward concentric ripples from main foreground skimmer & midground basin skimmer
    vec2 d1 = (uv - vec2(0.578, 0.728)) * vec2(1.0, 2.15);
    float r1 = length(d1);
    float ring1 = sin(r1 * 175.0 - t * 2.2) * exp(-r1 * 4.5);

    vec2 d2 = (uv - vec2(0.391, 0.578)) * vec2(1.0, 2.35);
    float r2 = length(d2);
    float ring2 = sin(r2 * 190.0 - t * 2.0) * exp(-r2 * 8.0);

    return w + 0.38 * ring1 + 0.24 * ring2;
  }

  void main() {
    vec2 imgUv = computeCoverUv(v_screenUv);
    vec4 baseColor = texture2D(u_tex, imgUv);

    if (u_motionScale <= 0.001) {
      gl_FragColor = baseColor;
      return;
    }

    float mask = computeWaterMask(imgUv);
    if (mask <= 0.002) {
      gl_FragColor = baseColor;
      return;
    }

    // Protect bright neutral concrete/steel struts overlapping edges while keeping colored sunset water fluid
    float baseLuma = dot(baseColor.rgb, vec3(0.299, 0.587, 0.114));
    float maxCh = max(baseColor.r, max(baseColor.g, baseColor.b));
    float minCh = min(baseColor.r, min(baseColor.g, baseColor.b));
    float chroma = maxCh - minCh;
    float brightNeutralGuard = 1.0 - smoothstep(0.42, 0.56, baseLuma) * smoothstep(0.11, 0.03, chroma);
    float effectiveMask = mask * brightNeutralGuard;

    if (effectiveMask <= 0.002) {
      gl_FragColor = baseColor;
      return;
    }

    // Surface slope gradient via central differences
    float epsU = 0.0016;
    float epsV = 0.0024;
    float t = u_time;
    float dHdU = (waterHeight(imgUv + vec2(epsU, 0.0), t) - waterHeight(imgUv - vec2(epsU, 0.0), t)) / (2.0 * epsU);
    float dHdV = (waterHeight(imgUv + vec2(0.0, epsV), t) - waterHeight(imgUv - vec2(0.0, epsV), t)) / (2.0 * epsV);

    vec2 slope = vec2(dHdU, dHdV) * 0.000068 * effectiveMask * u_motionScale;
    vec2 sampleUv = clamp(imgUv + slope, 0.001, 0.999);

    // Ensure refracted lookup does not pull non-water rim pixels onto water surface
    float sampleMask = computeWaterMask(sampleUv);
    vec2 safeUv = mix(imgUv, sampleUv, smoothstep(0.05, 0.45, sampleMask));
    vec4 refracted = texture2D(u_tex, safeUv);

    // Natural sunset & floodlight specular glints modulated smoothly by wave slope
    vec3 surfNormal = normalize(vec3(-dHdU * 0.0022, -dHdV * 0.0016, 1.0));
    vec3 sunsetLightDir = normalize(vec3(0.45, -0.58, 0.68));
    vec3 viewDir = normalize(vec3(0.0, -0.18, 1.0));
    vec3 halfVec = normalize(sunsetLightDir + viewDir);
    float spec = pow(max(dot(surfNormal, halfVec), 0.0), 14.0);

    // Blend subtle warm amber sun glints on right sunset-lit side & cool sky highlights on left
    vec3 glintTone = mix(
      vec3(0.72, 0.86, 1.00),
      vec3(1.00, 0.80, 0.56),
      smoothstep(0.45, 0.85, imgUv.x)
    );
    float glintIntensity = spec * (0.075 + 0.16 * smoothstep(0.10, 0.48, baseLuma)) * effectiveMask * u_motionScale;

    // Gentle crest/trough micro-shading to give ripples realistic depth
    float waveShade = clamp(waterHeight(imgUv, t) * 0.028 * effectiveMask * u_motionScale, -0.045, 0.055);

    vec3 finalRgb = refracted.rgb * (1.0 + waveShade) + glintTone * glintIntensity;
    gl_FragColor = vec4(mix(baseColor.rgb, finalRgb, smoothstep(0.0, 0.25, effectiveMask)), 1.0);
  }
`;

export function WaterBasinCanvas({ src = '/assets/landing-hero-facility.jpg' }) {
  const canvasRef = useRef(null);
  const [webglReady, setWebglReady] = useState(false);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return undefined;

    const motionQuery = window.matchMedia('(prefers-reduced-motion: reduce)');
    let reducedMotion = motionQuery.matches;
    const handleMotionChange = (e) => {
      reducedMotion = e.matches;
    };
    motionQuery.addEventListener?.('change', handleMotionChange);

    const gl = canvas.getContext('webgl', {
      alpha: true,
      antialias: true,
      powerPreference: 'high-performance',
    });

    if (!gl) {
      return () => {
        motionQuery.removeEventListener?.('change', handleMotionChange);
      };
    }

    const compileShader = (type, source) => {
      const s = gl.createShader(type);
      gl.shaderSource(s, source);
      gl.compileShader(s);
      if (!gl.getShaderParameter(s, gl.COMPILE_STATUS)) {
        gl.deleteShader(s);
        return null;
      }
      return s;
    };

    const vs = compileShader(gl.VERTEX_SHADER, VERTEX_SHADER);
    const fs = compileShader(gl.FRAGMENT_SHADER, FRAGMENT_SHADER);
    if (!vs || !fs) {
      return () => {
        motionQuery.removeEventListener?.('change', handleMotionChange);
      };
    }

    const program = gl.createProgram();
    gl.attachShader(program, vs);
    gl.attachShader(program, fs);
    gl.linkProgram(program);
    if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
      return () => {
        motionQuery.removeEventListener?.('change', handleMotionChange);
      };
    }

    const buf = gl.createBuffer();
    gl.bindBuffer(gl.ARRAY_BUFFER, buf);
    gl.bufferData(
      gl.ARRAY_BUFFER,
      new Float32Array([-1, -1, 1, -1, -1, 1, -1, 1, 1, -1, 1, 1]),
      gl.STATIC_DRAW
    );

    const posLoc = gl.getAttribLocation(program, 'a_pos');
    const uRes = gl.getUniformLocation(program, 'u_resolution');
    const uImgSize = gl.getUniformLocation(program, 'u_imgSize');
    const uFocus = gl.getUniformLocation(program, 'u_focusPoint');
    const uTime = gl.getUniformLocation(program, 'u_time');
    const uZoom = gl.getUniformLocation(program, 'u_zoom');
    const uMotionScale = gl.getUniformLocation(program, 'u_motionScale');

    const texture = gl.createTexture();
    gl.bindTexture(gl.TEXTURE_2D, texture);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);

    let rafId = 0;
    let disposed = false;
    let imgLoaded = false;
    let imgW = 1344;
    let imgH = 756;

    const resizeCanvas = () => {
      const parent = canvas.parentElement;
      if (!parent) return;
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const w = Math.max(1, Math.round(parent.clientWidth * dpr));
      const h = Math.max(1, Math.round(parent.clientHeight * dpr));
      if (canvas.width !== w || canvas.height !== h) {
        canvas.width = w;
        canvas.height = h;
      }
      gl.viewport(0, 0, w, h);
    };

    const img = new Image();
    img.crossOrigin = 'anonymous';
    const applyLoadedImage = () => {
      if (disposed || imgLoaded) return;
      imgW = img.naturalWidth || 1344;
      imgH = img.naturalHeight || 756;
      gl.bindTexture(gl.TEXTURE_2D, texture);
      gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, img);
      imgLoaded = true;
      resizeCanvas();
      setWebglReady(true);
    };
    img.onload = applyLoadedImage;
    img.src = src;
    if (img.complete && img.naturalWidth > 0) {
      applyLoadedImage();
    }

    const startTime = performance.now();
    const render = (now) => {
      if (disposed) return;
      if (imgLoaded && !document.hidden) {
        resizeCanvas();
        const elapsed = (now - startTime) * 0.001;
        const viewAspect = canvas.width / Math.max(canvas.height, 1);
        // Bias focus toward circular water basins on narrower tablet/mobile screens so water remains framed
        const focusX = viewAspect < 1.1 ? 0.56 : 0.52;
        const focusY = viewAspect < 1.1 ? 0.68 : 0.56;
        // Subtle 2.6% slow atmospheric breathing zoom unless reduced-motion is set
        const zoom = reducedMotion ? 1.0 : 1.0 + 0.026 * (0.5 - 0.5 * Math.cos(elapsed * 0.16));

        gl.useProgram(program);
        gl.bindBuffer(gl.ARRAY_BUFFER, buf);
        gl.enableVertexAttribArray(posLoc);
        gl.vertexAttribPointer(posLoc, 2, gl.FLOAT, false, 0, 0);

        gl.uniform2f(uRes, canvas.width, canvas.height);
        gl.uniform2f(uImgSize, imgW, imgH);
        gl.uniform2f(uFocus, focusX, focusY);
        gl.uniform1f(uTime, reducedMotion ? 0.0 : elapsed);
        gl.uniform1f(uZoom, zoom);
        gl.uniform1f(uMotionScale, reducedMotion ? 0.0 : 1.0);
        gl.drawArrays(gl.TRIANGLES, 0, 6);
      }
      rafId = requestAnimationFrame(render);
    };

    rafId = requestAnimationFrame(render);
    window.addEventListener('resize', resizeCanvas);

    return () => {
      disposed = true;
      cancelAnimationFrame(rafId);
      window.removeEventListener('resize', resizeCanvas);
      motionQuery.removeEventListener?.('change', handleMotionChange);
      gl.deleteTexture(texture);
      gl.deleteBuffer(buf);
      gl.deleteProgram(program);
      gl.deleteShader(vs);
      gl.deleteShader(fs);
    };
  }, [src]);

  return (
    <div className="landing-water-backdrop" aria-hidden="true">
      {/* Instant static poster image / graceful non-WebGL fallback */}
      <img
        src={src}
        alt=""
        className="landing-hero-poster"
      />
      <canvas
        ref={canvasRef}
        className={`landing-hero-canvas ${webglReady ? 'ready' : ''}`}
      />
    </div>
  );
}
