(function (root) {
'use strict';

const esc = s => { if (!s && s !== 0) return ''; return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;'); };
const formatSize = b => b < 1024 ? b + ' B' : b < 1048576 ? (b/1024).toFixed(1) + ' KB' : (b/1048576).toFixed(2) + ' MB';

async function sha256hex(buf) {
    // crypto.subtle exists only in secure contexts. The dashboard runs this
    // engine in a blob: worker of a sandboxed (opaque-origin) iframe, which is
    // not one, so fall back to the plain-JS digest there.
    if (typeof crypto !== 'undefined' && crypto.subtle) {
        const h = await crypto.subtle.digest('SHA-256', buf);
        return Array.from(new Uint8Array(h)).map(b => b.toString(16).padStart(2,'0')).join('');
    }
    return sha256hexSync(buf);
}
const SHA256_K = new Uint32Array([
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
]);
function sha256hexSync(buf) {
    const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
    const H = new Uint32Array([0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19]);
    const W = new Uint32Array(64);
    const block = (src, off) => {
        for (let i = 0; i < 16; i++) {
            const j = off + i * 4;
            W[i] = (src[j] << 24) | (src[j + 1] << 16) | (src[j + 2] << 8) | src[j + 3];
        }
        for (let i = 16; i < 64; i++) {
            const w15 = W[i - 15], w2 = W[i - 2];
            const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
            const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
            W[i] = W[i - 16] + s0 + W[i - 7] + s1;
        }
        let a = H[0], b = H[1], c = H[2], d = H[3], e = H[4], f = H[5], g = H[6], h = H[7];
        for (let i = 0; i < 64; i++) {
            const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
            const t1 = (h + S1 + ((e & f) ^ (~e & g)) + SHA256_K[i] + W[i]) >>> 0;
            const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
            const t2 = (S0 + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
            h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
        }
        H[0] += a; H[1] += b; H[2] += c; H[3] += d; H[4] += e; H[5] += f; H[6] += g; H[7] += h;
    };
    const len = bytes.length;
    const full = len - (len % 64);
    for (let off = 0; off < full; off += 64) block(bytes, off);
    const rem = len - full;
    const tail = new Uint8Array(rem < 56 ? 64 : 128);
    tail.set(bytes.subarray(full));
    tail[rem] = 0x80;
    const bits = len * 8;
    const hi = Math.floor(bits / 0x100000000), lo = bits >>> 0;
    const n = tail.length;
    tail[n - 8] = hi >>> 24; tail[n - 7] = (hi >>> 16) & 0xff; tail[n - 6] = (hi >>> 8) & 0xff; tail[n - 5] = hi & 0xff;
    tail[n - 4] = lo >>> 24; tail[n - 3] = (lo >>> 16) & 0xff; tail[n - 2] = (lo >>> 8) & 0xff; tail[n - 1] = lo & 0xff;
    for (let off = 0; off < n; off += 64) block(tail, off);
    return Array.from(H).map(x => x.toString(16).padStart(8, '0')).join('');
}
async function md5hex(buf) {
    const b = new Uint8Array(buf);
    let a0=0x67452301,b0=0xefcdab89,c0=0x98badcfe,d0=0x10325476;
    const s=[7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21];
    const K=[0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee,0xf57c0faf,0x4787c62a,0xa8304613,0xfd469501,0x698098d8,0x8b44f7af,0xffff5bb1,0x895cd7be,0x6b901122,0xfd987193,0xa679438e,0x49b40821,0xf61e2562,0xc040b340,0x265e5a51,0xe9b6c7aa,0xd62f105d,0x02441453,0xd8a1e681,0xe7d3fbc8,0x21e1cde6,0xc33707d6,0xf4d50d87,0x455a14ed,0xa9e3e905,0xfcefa3f8,0x676f02d9,0x8d2a4c8a,0xfffa3942,0x8771f681,0x6d9d6122,0xfde5380c,0xa4beea44,0x4bdecfa9,0xf6bb4b60,0xbebfbc70,0x289b7ec6,0xeaa127fa,0xd4ef3085,0x04881d05,0xd9d4d039,0xe6db99e5,0x1fa27cf8,0xc4ac5665,0xf4292244,0x432aff97,0xab9423a7,0xfc93a039,0x655b59c3,0x8f0ccc92,0xffeff47d,0x85845dd1,0x6fa87e4f,0xfe2ce6e0,0xa3014314,0x4e0811a1,0xf7537e82,0xbd3af235,0x2ad7d2bb,0xeb86d391];
    const len=b.length,bitLen=len*8;
    const padLen=len+1+((56-(len+1)%64+64)%64)+8;
    const pad=new Uint8Array(padLen);
    pad.set(b);pad[len]=0x80;
    const dv=new DataView(pad.buffer);
    dv.setUint32(padLen-8,bitLen>>>0,true);dv.setUint32(padLen-4,Math.floor(bitLen/0x100000000),true);
    for(let i=0;i<padLen;i+=64){
        const M=[];for(let j=0;j<16;j++)M[j]=dv.getUint32(i+j*4,true);
        let A=a0,B=b0,C=c0,D=d0;
        for(let j=0;j<64;j++){
            let F,g;
            if(j<16){F=(B&C)|((~B)&D);g=j;}
            else if(j<32){F=(D&B)|((~D)&C);g=(5*j+1)%16;}
            else if(j<48){F=B^C^D;g=(3*j+5)%16;}
            else{F=C^(B|(~D));g=(7*j)%16;}
            F=(F+A+K[j]+M[g])>>>0;A=D;D=C;C=B;B=(B+((F<<s[j])|(F>>>(32-s[j]))))>>>0;
        }
        a0=(a0+A)>>>0;b0=(b0+B)>>>0;c0=(c0+C)>>>0;d0=(d0+D)>>>0;
    }
    const hex=v=>[v&0xff,(v>>8)&0xff,(v>>16)&0xff,(v>>24)&0xff].map(x=>x.toString(16).padStart(2,'0')).join('');
    return hex(a0)+hex(b0)+hex(c0)+hex(d0);
}
function sdkToVer(s) {
    const M = {14:'4.0',15:'4.0.3',16:'4.1',17:'4.2',18:'4.3',19:'4.4',21:'5.0',22:'5.1',23:'6.0',24:'7.0',25:'7.1',26:'8.0',27:'8.1',28:'9',29:'10',30:'11',31:'12',32:'12L',33:'13',34:'14',35:'15'};
    return M[s] || String(s);
}

const sleep = ms => new Promise(r => setTimeout(r, ms));
const yield_ = () => sleep(0);

class AXMLParser {
    constructor(buffer) {
        const ab = buffer instanceof ArrayBuffer ? buffer : buffer.buffer;
        this.v = new DataView(ab);
        this.b = new Uint8Array(ab);
        this.strings = [];
        this.stack = [];
        this.root = null;
        this.cur = null;
    }
    u16(o) { return this.v.getUint16(o, true); }
    u32(o) { return this.v.getUint32(o, true); }

    parseStringPool(off) {
        const headerSize = this.u16(off + 2) || 28;
        const cnt = this.u32(off + 8);
        const flags = this.u32(off + 16);
        const strStart = this.u32(off + 20);
        const isU8 = !!(flags & 0x100);
        const base = off + strStart;
        const dec = new TextDecoder('utf-8', { fatal: false });
        const dec16 = new TextDecoder('utf-16le', { fatal: false });
        for (let i = 0; i < cnt; i++) {
            const tableOff = off + headerSize + i * 4;
            if (tableOff + 4 > this.b.length) break;
            const so = base + this.u32(tableOff);
            if (so >= this.b.length) { this.strings.push(''); continue; }
            try {
                if (isU8) {
                    let p = so;
                    let len = this.b[p++];
                    if (len & 0x80) len = ((len & 0x7F) << 8) | this.b[p++];
                    let len2 = this.b[p++];
                    if (len2 & 0x80) len2 = ((len2 & 0x7F) << 8) | this.b[p++];
                    const end = p + len2;
                    this.strings.push(dec.decode(this.b.slice(p, Math.min(end, this.b.length))));
                } else {
                    let p = so;
                    let len = this.u16(p); p += 2;
                    if (len & 0x8000) { len = ((len & 0x7FFF) << 16) | this.u16(p); p += 2; }
                    const bytes = len * 2;
                    this.strings.push(dec16.decode(this.b.slice(p, Math.min(p + bytes, this.b.length))));
                }
            } catch(e) { this.strings.push(''); }
        }
    }
    parseStartNs(off) { }
    parseStartElem(off) {
        if (off + 36 > this.b.length) return;
        const nameIdx  = this.u32(off + 20);
        const attrStart = this.u16(off + 24);
        const attrSize = Math.max(this.u16(off + 26), 20);
        const attrCnt  = this.u16(off + 28);
        const elem = { tag: this.strings[nameIdx] || '', attribs: {}, children: [] };
        const attrsBase = off + 16 + attrStart;
        for (let i = 0; i < attrCnt; i++) {
            const ao = attrsBase + i * attrSize;
            if (ao + 20 > this.b.length) break;
            const nm = this.u32(ao + 4);
            const rs = this.u32(ao + 8);
            const dt = ao + 15 < this.b.length ? this.b[ao + 15] : 0;
            const dv = this.u32(ao + 16);
            const key = this.strings[nm] || '';
            if (!key) continue;
            let val;
            switch (dt) {
                case 0x03: val = (rs !== 0xFFFFFFFF && rs < this.strings.length) ? (this.strings[rs] ?? '') : ''; break;
                case 0x10: val = dv | 0; break;
                case 0x11: val = '0x' + (dv >>> 0).toString(16); break;
                case 0x12: val = dv !== 0; break;
                default:   val = (rs !== 0xFFFFFFFF && rs < this.strings.length) ? (this.strings[rs] ?? dv) : dv;
            }
            elem.attribs[key] = val;
        }
        if (this.cur) { this.stack.push(this.cur); this.cur.children.push(elem); }
        else { this.root = elem; }
        this.cur = elem;
    }
    parseEndElem() { if (this.stack.length) this.cur = this.stack.pop(); }

    parse() {
        try {
            if (this.b.length < 8) return null;
            if (this.u16(0) !== 0x0003) return null;
            let pos = 8;
            let iterations = 0;
            while (pos < this.b.length - 8 && iterations++ < 200000) {
                if (pos + 8 > this.b.length) break;
                const ct = this.u16(pos);
                const cs = this.u32(pos + 4);
                if (!cs || cs > this.b.length || pos + cs > this.b.length) break;
                if (ct === 0x0001) this.parseStringPool(pos);
                else if (ct === 0x0100) this.parseStartNs(pos);
                else if (ct === 0x0102) this.parseStartElem(pos);
                else if (ct === 0x0103) this.parseEndElem();
                pos += cs;
            }
        } catch(e) { }
        return this.root;
    }
}

function parseArsc(buffer) {
    try {
        const ab = buffer instanceof ArrayBuffer ? buffer : buffer.buffer;
        const v = new DataView(ab);
        const b = new Uint8Array(ab);
        if (b.length < 40) return null;
        const u16 = o => v.getUint16(o, true);
        const u32 = o => v.getUint32(o, true);

        if (u16(0) !== 0x0002) return null;

        const poolOff = 12;
        if (u16(poolOff) !== 0x0001) return null;

        const poolHeaderSize = u16(poolOff + 2) || 28;
        const cnt = Math.min(u32(poolOff + 8), 60000);
        const flags = u32(poolOff + 16);
        const strStart = u32(poolOff + 20);
        const isU8 = !!(flags & 0x100);
        const base = poolOff + strStart;
        const dec = new TextDecoder('utf-8', { fatal: false });
        const dec16 = new TextDecoder('utf-16le', { fatal: false });

        const strings = [];
        for (let i = 0; i < cnt; i++) {
            const tableOff = poolOff + poolHeaderSize + i * 4;
            if (tableOff + 4 > b.length) break;
            const so = base + u32(tableOff);
            if (so >= b.length || so < base) { strings.push(''); continue; }
            try {
                if (isU8) {
                    let p = so;
                    let len = b[p++];
                    if (len & 0x80) len = ((len & 0x7F) << 8) | b[p++];
                    let len2 = b[p++];
                    if (len2 & 0x80) len2 = ((len2 & 0x7F) << 8) | b[p++];
                    strings.push(dec.decode(b.slice(p, Math.min(p + len2, b.length))));
                } else {
                    let p = so;
                    let len = u16(p); p += 2;
                    if (len & 0x8000) { len = ((len & 0x7FFF) << 16) | u16(p); p += 2; }
                    strings.push(dec16.decode(b.slice(p, Math.min(p + len * 2, b.length))));
                }
            } catch(e) { strings.push(''); }
        }

        const allStrings = strings.filter(s => s.length > 0 && s.length < 1000);
        return { strings: allStrings, allStrings };
    } catch(e) { return null; }
}

function renderArsc(arscData) {
    if (!arscData || !arscData.strings.length) return 'Could not parse resources.arsc';
    return `resources.arsc -${arscData.strings.length} strings\n\n` +
        arscData.strings.filter(s => s.trim()).join('\n');
}

class DEXParser {
    constructor(buf) {
        const ab = buf instanceof ArrayBuffer ? buf : buf.buffer;
        this.v = new DataView(ab);
        this.b = new Uint8Array(ab);
    }
    u16(o) { return this.v.getUint16(o, true); }
    u32(o) { return this.v.getUint32(o, true); }
    uleb(p) {
        let r = 0, s = 0, x, itr = 0;
        do { if (p >= this.b.length || itr++ > 6) return { v: 0, p }; x = this.b[p++]; r |= (x & 0x7F) << s; s += 7; } while (x & 0x80);
        return { v: r, p };
    }

    parse() {
        try {
            if (this.b.length < 112) return null;
            const magic = new TextDecoder().decode(this.b.slice(0, 4));
            if (magic !== 'dex\n') return null;
            const H = {
                strSize: this.u32(56),  strOff: this.u32(60),
                typSize: this.u32(64),  typOff: this.u32(68),
                protoSize: this.u32(72), protoOff: this.u32(76),
                fldSize: this.u32(80),  fldOff: this.u32(84),
                mthSize: this.u32(88),  mthOff: this.u32(92),
                clsSize: this.u32(96),  clsOff: this.u32(100)
            };
            if (H.strSize > 2000000 || H.typSize > 1000000 || H.mthSize > 1000000 || H.clsSize > 500000) return null;
            const strings = this._strings(H);
            const types   = this._types(H, strings);
            const protos  = this._protos(H, strings, types);
            const fields  = this._fields(H, strings, types);
            const methods = this._methods(H, strings, types, protos);
            const classes = this._classes(H, strings, types, methods, fields);
            return { strings, types, fields, methods, classes };
        } catch(e) { return null; }
    }

    _strings(H) {
        const dec = new TextDecoder('utf-8', { fatal: false });
        const out = [];
        const limit = Math.min(H.strSize, 50000);
        for (let i = 0; i < limit; i++) {
            const tableOff = H.strOff + i * 4;
            if (tableOff + 4 > this.b.length) break;
            const dataOff = this.u32(tableOff);
            if (dataOff >= this.b.length) { out.push(''); continue; }
            let p = dataOff, r = 0, shift = 0, x, itr = 0;
            do { if (p >= this.b.length || itr++ > 5) break; x = this.b[p++]; r |= (x & 0x7F) << shift; shift += 7; } while (x & 0x80);
            if (r > 4096) { out.push(''); continue; }
            let end = p, maxEnd = Math.min(p + 8192, this.b.length);
            while (end < maxEnd && this.b[end] !== 0) end++;
            out.push(dec.decode(this.b.slice(p, end)));
        }
        return out;
    }

    _types(H, strs) {
        const o = [];
        const limit = Math.min(H.typSize, 50000);
        for (let i = 0; i < limit; i++) {
            const off = H.typOff + i * 4;
            if (off + 4 > this.b.length) break;
            const idx = this.u32(off);
            o.push(idx < strs.length ? strs[idx] : '');
        }
        return o;
    }

    _protos(H, strs, types) {
        const o = [];
        const limit = Math.min(H.protoSize, 50000);
        for (let i = 0; i < limit; i++) {
            const x = H.protoOff + i * 12;
            if (x + 12 > this.b.length) break;
            const retIdx = this.u32(x + 4);
            const paramsOff = this.u32(x + 8);
            const ret = retIdx < types.length ? types[retIdx] : 'V';
            const params = [];
            if (paramsOff && paramsOff + 4 <= this.b.length) {
                const pCnt = Math.min(this.u32(paramsOff), 20);
                for (let j = 0; j < pCnt; j++) {
                    const po = paramsOff + 4 + j * 2;
                    if (po + 2 > this.b.length) break;
                    const ti = this.u16(po);
                    params.push(ti < types.length ? types[ti] : '');
                }
            }
            o.push({ ret, params });
        }
        return o;
    }

    _fields(H, strs, types) {
        const o = [];
        const limit = Math.min(H.fldSize, 100000);
        for (let i = 0; i < limit; i++) {
            const x = H.fldOff + i * 8;
            if (x + 8 > this.b.length) break;
            const ci = this.u16(x), ti = this.u16(x + 2), ni = this.u32(x + 4);
            o.push({
                cls:  ci < types.length ? types[ci] : '',
                type: ti < types.length ? types[ti] : '',
                name: ni < strs.length  ? strs[ni]  : ''
            });
        }
        return o;
    }

    _methods(H, strs, types, protos) {
        const o = [];
        const limit = Math.min(H.mthSize, 100000);
        for (let i = 0; i < limit; i++) {
            const x = H.mthOff + i * 8;
            if (x + 8 > this.b.length) break;
            const ci = this.u16(x), pi = this.u16(x + 2), ni = this.u32(x + 4);
            const proto = pi < protos.length ? protos[pi] : null;
            o.push({
                cls:        ci < types.length ? types[ci] : '',
                name:       ni < strs.length  ? strs[ni]  : '',
                returnType: proto ? proto.ret    : 'V',
                paramTypes: proto ? proto.params : []
            });
        }
        return o;
    }

    _classes(H, strs, types, methods, fields) {
        const o = [];
        const limit = Math.min(H.clsSize, 20000);
        for (let i = 0; i < limit; i++) {
            const x = H.clsOff + i * 32;
            if (x + 32 > this.b.length) break;
            const ci = this.u32(x), flags = this.u32(x + 4), si = this.u32(x + 8);
            const ifaceOff = this.u32(x + 12);
            const src = this.u32(x + 16), dataOff = this.u32(x + 24);
            const cls = {
                name:      ci < types.length ? types[ci] : '',
                superName: si !== 0xFFFFFFFF && si < types.length ? types[si] : '',
                srcFile:   src !== 0xFFFFFFFF && src < strs.length ? strs[src] : '',
                flags,
                interfaces: [],
                methods: [],
                fields: []
            };
            if (ifaceOff && ifaceOff + 4 <= this.b.length) {
                const cnt = Math.min(this.u32(ifaceOff), 10);
                for (let j = 0; j < cnt; j++) {
                    const po = ifaceOff + 4 + j * 2;
                    if (po + 2 > this.b.length) break;
                    const ti = this.u16(po);
                    if (ti < types.length) cls.interfaces.push(types[ti]);
                }
            }
            if (dataOff && dataOff < this.b.length) {
                try {
                    const cd = this._classData(dataOff, methods, fields);
                    cls.methods = cd.methods;
                    cls.fields  = cd.fields;
                } catch(e) {}
            }
            o.push(cls);
        }
        return o;
    }

    _classData(off, allM, allF) {
        let p = off;
        const r = () => { const { v, p: np } = this.uleb(p); p = np; return v; };
        const sf = r(), ins = r(), dm = r(), vm = r();
        if (sf + ins > 10000 || dm + vm > 10000) return { fields: [], methods: [] };
        const fields = []; let fIdx = 0;
        for (let i = 0; i < sf + ins; i++) {
            const d = r(), af = r(); fIdx += d;
            if (fIdx < allF.length) fields.push({ ...allF[fIdx], flags: af, isStatic: i < sf });
        }
        const methods = []; let mIdx = 0;
        for (let i = 0; i < dm + vm; i++) {
            const d = r(), af = r(), co = r(); mIdx += d;
            if (mIdx < allM.length) methods.push({ ...allM[mIdx], af, co, isDirect: i < dm });
        }
        return { fields, methods };
    }
}

class CertParser {
    constructor(buf) {
        this.b = new Uint8Array(buf instanceof ArrayBuffer ? buf : buf.buffer);
        this.p = 0;
    }
    rb() { return this.p < this.b.length ? this.b[this.p++] : 0; }
    rl() {
        let n = this.rb();
        if (!(n & 0x80)) return n;
        const k = n & 0x7F;
        if (k > 4) return 0;
        let l = 0;
        for (let i = 0; i < k; i++) l = (l << 8) | this.rb();
        return l;
    }
    tlv() {
        if (this.p >= this.b.length) return null;
        const tag = this.rb();
        const len = this.rl();
        if (len < 0 || this.p + len > this.b.length) return null;
        const s = this.p;
        this.p += len;
        return { tag, len, s, e: this.p, d: this.b.slice(s, this.p) };
    }
    oid(d) {
        if (!d || !d.length) return '';
        let o = Math.floor(d[0] / 40) + '.' + (d[0] % 40);
        let v = 0;
        for (let i = 1; i < d.length; i++) {
            v = (v << 7) | (d[i] & 0x7F);
            if (!(d[i] & 0x80)) { o += '.' + v; v = 0; }
        }
        const M = {
            '2.5.4.3':'CN','2.5.4.6':'C','2.5.4.7':'L','2.5.4.8':'ST','2.5.4.10':'O','2.5.4.11':'OU',
            '1.2.840.113549.1.1.4':'MD5withRSA','1.2.840.113549.1.1.5':'SHA1withRSA',
            '1.2.840.113549.1.1.11':'SHA256withRSA','1.2.840.113549.1.1.12':'SHA384withRSA',
            '1.2.840.10045.4.3.2':'SHA256withECDSA','1.2.840.10045.4.3.3':'SHA384withECDSA'
        };
        return M[o] || o;
    }
    parseName(d) {
        const cp = new CertParser(d), out = {};
        let itr = 0;
        while (cp.p < d.length && itr++ < 20) {
            const set = cp.tlv(); if (!set) break;
            const sp = new CertParser(set.d), seq = sp.tlv(); if (!seq) continue;
            const ap = new CertParser(seq.d), ot = ap.tlv(), vt = ap.tlv();
            if (!ot || !vt) continue;
            const k = this.oid(ot.d);
            try { out[k] = new TextDecoder('utf-8', { fatal: false }).decode(vt.d); } catch(e) {}
        }
        return out;
    }
    parseTime(tag, d) {
        try {
            const s = new TextDecoder().decode(d);
            if (tag === 0x17) { const yr = parseInt(s.slice(0, 2)); return `${yr >= 50 ? '19' : '20'}${s.slice(0,2)}-${s.slice(2,4)}-${s.slice(4,6)}`; }
            return `${s.slice(0,4)}-${s.slice(4,6)}-${s.slice(6,8)}`;
        } catch(e) { return '?'; }
    }
    findCert() {
        try {
            const top = this.tlv(); if (!top || top.tag !== 0x30) return null;
            const p = new CertParser(top.d);
            const ot = p.tlv(); if (!ot) return null;
            if (ot.tag !== 0x06) return this._x509direct();
            const ctx = p.tlv(); if (!ctx) return null;
            const sp = new CertParser(ctx.d), sd = sp.tlv(); if (!sd) return null;
            const ip = new CertParser(sd.d); ip.tlv(); ip.tlv(); ip.tlv();
            const cc = ip.tlv(); if (!cc) return null;
            const xp = new CertParser(cc.d), xs = xp.tlv();
            return xs ? this._x509(xs.d) : null;
        } catch(e) { return null; }
    }
    _x509direct() { this.p = 0; try { const s = this.tlv(); return s && s.tag === 0x30 ? this._x509(s.d) : null; } catch(e) { return null; } }
    _x509(d) {
        try {
            const tp = new CertParser(d), tbs = tp.tlv(); if (!tbs || tbs.tag !== 0x30) return null;
            const sa = tp.tlv();
            const res = { subject: {}, issuer: {}, validity: {}, sigAlg: '', serial: '', isDebug: false, isExpired: false };
            if (sa && sa.tag === 0x30) { const ap = new CertParser(sa.d), ot = ap.tlv(); if (ot && ot.tag === 0x06) res.sigAlg = this.oid(ot.d); }
            const ip = new CertParser(tbs.d); let cur = ip.tlv();
            if (cur && (cur.tag & 0xE0) === 0xA0) cur = ip.tlv();
            res.serial = Array.from(cur?.d || []).slice(0, 20).map(b => b.toString(16).padStart(2,'0')).join(':');
            ip.tlv();
            const iss = ip.tlv(); if (iss) res.issuer = this.parseName(iss.d);
            const val = ip.tlv();
            if (val) { const vp = new CertParser(val.d), nb = vp.tlv(), na = vp.tlv(); if (nb) res.validity.notBefore = this.parseTime(nb.tag, nb.d); if (na) res.validity.notAfter = this.parseTime(na.tag, na.d); }
            const sub = ip.tlv(); if (sub) res.subject = this.parseName(sub.d);
            const cn = res.subject.CN || '', org = res.subject.O || '';
            res.isDebug = cn.includes('Android Debug') || org === 'Android' || cn === 'Unknown';
            if (res.validity.notAfter) res.isExpired = new Date(res.validity.notAfter) < new Date();
            return res;
        } catch(e) { return null; }
    }
}

const ANDROID_RULES = [
    {
        id: 'world_readable', name: 'SharedPreferences World Readable', severity: 'issue',
        patterns: [/MODE_WORLD_READABLE/g, /openFileOutput\([^,]{1,80},\s*1\)/g],
        description: 'World-readable files can be read by any installed app on the device.', cwe: 'CWE-276', owasp: 'M2', masvs: 'STORAGE-2'
    },
    {
        id: 'world_writable', name: 'SharedPreferences World Writable', severity: 'issue',
        patterns: [/MODE_WORLD_WRITEABLE/g, /openFileOutput\([^,]{1,80},\s*2\)/g],
        description: 'World-writable files can be modified by any installed app on the device.', cwe: 'CWE-276', owasp: 'M2', masvs: 'STORAGE-2'
    },
    {
        id: 'external_storage', name: 'External Storage Write', severity: 'issue',
        patterns: [/getExternalStorageDirectory/g, /getExternalFilesDir/g, /Environment\.getExternal/g],
        description: 'External storage is world-readable. Never write sensitive data to external storage.', cwe: 'CWE-312', owasp: 'M2', masvs: 'STORAGE-2'
    },
    {
        id: 'sqlite_raw', name: 'SQLite Raw Query', severity: 'issue',
        patterns: [/rawQuery\s*\(/g, /execSQL\s*\(/g],
        description: 'Raw SQL queries without parameterization are vulnerable to injection attacks.', cwe: 'CWE-89', owasp: 'M7', masvs: 'PLATFORM-2'
    },
    {
        id: 'sqlite_plain', name: 'SQLite Unencrypted Database', severity: 'issue',
        patterns: [/SQLiteOpenHelper/g, /SQLiteDatabase/g, /openOrCreateDatabase/g],
        description: 'SQLite databases are stored unencrypted. Use encrypted storage for sensitive data.', cwe: 'CWE-312', owasp: 'M2', masvs: 'STORAGE-14'
    },
    {
        id: 'sqlcipher', name: 'SQLCipher Encrypted Database', severity: 'secure',
        patterns: [/SQLCipher/g, /net\.sqlcipher/g],
        description: 'SQLCipher is used for encrypted SQLite storage -a good security practice.', cwe: '', owasp: '', masvs: 'STORAGE-14'
    },
    {
        id: 'weak_md5', name: 'Weak Hash Algorithm (MD5)', severity: 'issue',
        patterns: [/MessageDigest\.getInstance\(["']MD5["']/gi, /DigestUtils\.md5/gi, /"MD5"/g],
        description: 'MD5 is cryptographically broken. Collisions can be generated trivially. Use SHA-256.', cwe: 'CWE-327', owasp: 'M5', masvs: 'CRYPTO-4'
    },
    {
        id: 'weak_sha1', name: 'Weak Hash Algorithm (SHA-1)', severity: 'issue',
        patterns: [/MessageDigest\.getInstance\(["']SHA-?1["']/gi, /DigestUtils\.sha1/gi],
        description: 'SHA-1 is deprecated due to practical collision attacks. Migrate to SHA-256.', cwe: 'CWE-327', owasp: 'M5', masvs: 'CRYPTO-4'
    },
    {
        id: 'weak_des', name: 'Weak Cipher (DES/3DES)', severity: 'issue',
        patterns: [/Cipher\.getInstance\(["']DES/gi, /DESKeySpec/g, /"DESede"/g],
        description: 'DES and Triple-DES are obsolete. Use AES-256-GCM for symmetric encryption.', cwe: 'CWE-327', owasp: 'M5', masvs: 'CRYPTO-3'
    },
    {
        id: 'ecb_mode', name: 'ECB Mode Encryption', severity: 'issue',
        patterns: [/\/ECB\//g, /AES\/ECB/g, /Cipher\.getInstance\(["']AES["']\)/gi],
        description: 'ECB mode reveals patterns in encrypted data. Use AES/GCM/NoPadding instead.', cwe: 'CWE-327', owasp: 'M5', masvs: 'CRYPTO-3'
    },
    {
        id: 'insecure_random', name: 'Insecure Random Generator', severity: 'issue',
        patterns: [/new\s+Random\s*\(/g, /java\.util\.Random/g, /Math\.random\s*\(/g],
        description: 'java.util.Random is predictable. Use java.security.SecureRandom for cryptographic operations.', cwe: 'CWE-330', owasp: 'M5', masvs: 'CRYPTO-6'
    },
    {
        id: 'null_cipher', name: 'NullCipher Usage', severity: 'issue',
        patterns: [/NullCipher/g],
        description: 'NullCipher performs no actual encryption. Data is stored/transmitted in plaintext.', cwe: 'CWE-327', owasp: 'M5', masvs: 'CRYPTO-3'
    },
    {
        id: 'hardcoded_iv', name: 'Hardcoded Initialization Vector', severity: 'issue',
        patterns: [/IvParameterSpec\s*\(\s*new\s+byte\s*\[\s*\]\s*\{/g, /new\s+IvParameterSpec\s*\(["']/g],
        description: 'A static IV makes encryption deterministic and compromises ciphertext confidentiality.', cwe: 'CWE-329', owasp: 'M5', masvs: 'CRYPTO-3'
    },
    {
        id: 'hardcoded_key', name: 'Hardcoded Encryption Key', severity: 'issue',
        patterns: [/SecretKeySpec\s*\(\s*["'][^"']{1,100}["']/g],
        description: 'Hardcoded keys can be extracted by anyone who reverse-engineers the APK.', cwe: 'CWE-321', owasp: 'M5', masvs: 'CRYPTO-1'
    },
    {
        id: 'http_url', name: 'Insecure HTTP URL', severity: 'issue',
        patterns: [/http:\/\/(?!localhost|127\.|10\.|192\.168)[a-zA-Z][a-zA-Z0-9._-]{3,}/g],
        description: 'Cleartext HTTP traffic can be intercepted. All endpoints should use HTTPS.', cwe: 'CWE-319', owasp: 'M3', masvs: 'NETWORK-1'
    },
    {
        id: 'ssl_disabled', name: 'SSL Validation Disabled', severity: 'issue',
        patterns: [/ALLOW_ALL_HOSTNAME_VERIFIER/g, /getInsecure\s*\(/g, /TrustAllX509/gi, /setHostnameVerifier\s*\(\s*ALLOW_ALL/g],
        description: 'Disabling SSL validation allows attackers to intercept encrypted connections.', cwe: 'CWE-295', owasp: 'M3', masvs: 'NETWORK-4'
    },
    {
        id: 'trust_all', name: 'Trust All SSL Certificates', severity: 'issue',
        // Bare 'checkServerTrusted'/'X509TrustManager' identifiers fire on EVERY
        // legitimate implementation too -- e.g. OkHttp's own internal
        // AndroidCertificateChainCleaner always contains both, calls the real
        // platform X509TrustManagerExtensions, and re-throws on failure. Verified
        // against a real banking app: 100% false positive on bare identifiers.
        // 'TrustAllCerts' (the textbook copy-paste-vulnerable class name) and a
        // literal EMPTY checkServerTrusted body are the actual "accepts everything"
        // signatures -- require one of those instead.
        patterns: [/TrustAllCerts/g, /checkServerTrusted\s*\([^)]*\)(?:\s*throws\s+[\w.]+)?\s*\{\s*\}/g],
        description: 'Accepting all certificates makes the app vulnerable to man-in-the-middle attacks.', cwe: 'CWE-295', owasp: 'M3', masvs: 'NETWORK-4'
    },
    {
        id: 'cert_pinning', name: 'Certificate Pinning Implemented', severity: 'secure',
        patterns: [/CertificatePinner/g, /pin-sha256/gi, /PublicKeyPinning/g],
        description: 'Certificate pinning is in place to prevent certificate substitution attacks.', cwe: '', owasp: '', masvs: 'NETWORK-4'
    },
    {
        id: 'ssl_error_override', name: 'WebView SSL Error Override', severity: 'issue',
        patterns: [/onReceivedSslError/g],
        description: 'Overriding onReceivedSslError without rejection allows connections with invalid certificates.', cwe: 'CWE-295', owasp: 'M3', masvs: 'NETWORK-4'
    },
    {
        id: 'webview_js', name: 'WebView JavaScript Enabled', severity: 'issue',
        patterns: [/setJavaScriptEnabled\s*\(\s*true/g, /javaScriptEnabled\s*=\s*true/g],
        description: 'Enabling JavaScript in WebView is a prerequisite for cross-site scripting attacks.', cwe: 'CWE-79', owasp: 'M7', masvs: 'PLATFORM-6'
    },
    {
        id: 'webview_addjs', name: 'WebView addJavascriptInterface', severity: 'issue',
        patterns: [/addJavascriptInterface\s*\(/g, /@JavascriptInterface/g],
        description: 'Exposes Java methods to JavaScript -enables remote code execution on Android < 4.2.', cwe: 'CWE-749', owasp: 'M7', masvs: 'PLATFORM-6'
    },
    {
        id: 'webview_file', name: 'WebView File Access Enabled', severity: 'issue',
        patterns: [/setAllowFileAccess\s*\(\s*true/g, /setAllowFileAccessFromFileURLs\s*\(\s*true/g, /setAllowUniversalAccessFromFileURLs\s*\(\s*true/g],
        description: 'WebView file access allows malicious scripts to read arbitrary files via file:// URIs.', cwe: 'CWE-200', owasp: 'M7', masvs: 'PLATFORM-6'
    },
    {
        id: 'webview_savepass', name: 'WebView Password Saving', severity: 'issue',
        patterns: [/setSavePassword\s*\(\s*true/g],
        description: 'Saved WebView passwords can be recovered from device storage.', cwe: 'CWE-256', owasp: 'M2', masvs: 'STORAGE-14'
    },
    {
        id: 'runtime_exec', name: 'Runtime Command Execution', severity: 'issue',
        patterns: [/Runtime\.getRuntime\(\)\.exec\s*\(/g, /ProcessBuilder\s*\(/g],
        description: 'Dynamic process execution with user-controlled input enables OS command injection.', cwe: 'CWE-78', owasp: 'M7', masvs: 'CODE-6'
    },
    {
        id: 'implicit_intent', name: 'Implicit Intent', severity: 'issue',
        patterns: [/new\s+Intent\s*\(\s*["']android\./g, /sendBroadcast\s*\(\s*new\s+Intent/g],
        description: 'Implicit intents can be intercepted or redirected by other installed applications.', cwe: 'CWE-925', owasp: 'M1', masvs: 'PLATFORM-1'
    },
    {
        id: 'sticky_broadcast', name: 'Sticky Broadcast', severity: 'issue',
        patterns: [/sendStickyBroadcast/g, /sendStickyOrderedBroadcast/g],
        description: 'Sticky broadcasts are deprecated (API 21) and accessible to any app.', cwe: 'CWE-200', owasp: 'M1', masvs: 'PLATFORM-2'
    },
    {
        id: 'pending_mutable', name: 'Mutable PendingIntent', severity: 'issue',
        patterns: [/FLAG_MUTABLE/g],
        description: 'Mutable PendingIntents can be hijacked. Use FLAG_IMMUTABLE on Android 12+.', cwe: 'CWE-927', owasp: 'M1', masvs: 'PLATFORM-1'
    },
    {
        id: 'hardcoded_pw', name: 'Hardcoded Password/Secret', severity: 'issue',
        patterns: [/password\s*=\s*["'][^"'\n]{3,80}["']/gi, /secret\s*=\s*["'][^"'\n]{4,80}["']/gi, /api[_-]?key\s*=\s*["'][^"'\n]{8,80}["']/gi],
        description: 'Hardcoded credentials embedded in APKs are trivially recoverable via static analysis.', cwe: 'CWE-798', owasp: 'M9', masvs: 'STORAGE-14'
    },
    {
        id: 'hardcoded_token', name: 'Hardcoded Token/Bearer', severity: 'issue',
        patterns: [/Bearer\s+[A-Za-z0-9\-_]{20,}/g, /authorization\s*[:=]\s*["'][^"'\n]{20,80}["']/gi],
        description: 'Authentication tokens must be fetched dynamically, not embedded in the binary.', cwe: 'CWE-798', owasp: 'M9', masvs: 'STORAGE-14'
    },
    {
        id: 'aws_key', name: 'AWS Credentials Exposed', severity: 'issue',
        patterns: [/AKIA[0-9A-Z]{16}/g],
        description: 'AWS access key found. Rotate credentials immediately in AWS IAM console.', cwe: 'CWE-798', owasp: 'M9', masvs: 'STORAGE-14'
    },
    {
        id: 'google_key', name: 'Google API Key Exposed', severity: 'issue',
        patterns: [/AIza[0-9A-Za-z\-_]{35}/g],
        description: 'Google API key embedded in the APK. Restrict key scope in Google Cloud Console.', cwe: 'CWE-798', owasp: 'M9', masvs: 'STORAGE-14'
    },
    {
        id: 'firebase_url', name: 'Firebase Database URL', severity: 'issue',
        patterns: [/[a-zA-Z0-9\-]+\.firebaseio\.com/gi, /[a-zA-Z0-9\-]+\.firebasedatabase\.app/gi],
        description: 'Firebase database URL found. Verify that security rules block unauthorized access.', cwe: 'CWE-200', owasp: 'M1', masvs: 'STORAGE-12'
    },
    {
        id: 'aws_s3', name: 'AWS S3 Bucket URL', severity: 'issue',
        patterns: [/[a-z0-9\-]+\.s3[.\-][a-z0-9\-]+\.amazonaws\.com/gi],
        description: 'S3 bucket URL detected. Verify the bucket policy does not permit public access.', cwe: 'CWE-200', owasp: 'M1', masvs: 'STORAGE-12'
    },
    {
        id: 'localhost_url', name: 'Debug/Localhost URL', severity: 'issue',
        patterns: [/https?:\/\/localhost[\/:]/gi, /https?:\/\/127\.0\.0\.1[\/:]/g],
        description: 'Development/debug endpoints found in the release binary. Remove before shipping.', cwe: 'CWE-489', owasp: 'M1', masvs: 'CODE-4'
    },
    {
        id: 'jwt_hardcoded', name: 'Hardcoded JWT Token', severity: 'issue',
        patterns: [/eyJ[A-Za-z0-9\-_]{10,}\.eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}/g],
        description: 'A signed JWT was found embedded in the binary -tokens must not be hardcoded.', cwe: 'CWE-798', owasp: 'M9', masvs: 'STORAGE-14'
    },
    {
        id: 'private_key', name: 'Private Key Material', severity: 'issue',
        patterns: [/-----BEGIN (?:RSA )?PRIVATE KEY-----/g, /-----BEGIN EC PRIVATE KEY-----/g],
        description: 'Private key material embedded in the APK allows complete impersonation.', cwe: 'CWE-321', owasp: 'M9', masvs: 'CRYPTO-1'
    },
    {
        id: 'android_keystore', name: 'Android Keystore Used', severity: 'secure',
        patterns: [/AndroidKeyStore/g, /KeyStore\.getInstance\(["']AndroidKeyStore["']/g],
        description: 'Android Keystore provides hardware-backed cryptographic key storage.', cwe: '', owasp: '', masvs: 'STORAGE-1'
    },
    {
        id: 'biometric', name: 'Biometric Authentication', severity: 'issue',
        patterns: [/BiometricPrompt/g, /FingerprintManager/g, /BiometricManager/g],
        description: 'Biometric authentication (fingerprint/face) is implemented.', cwe: '', owasp: '', masvs: 'AUTH-8'
    },
    {
        id: 'root_detect', name: 'Root Detection', severity: 'secure',
        patterns: [/RootBeer/g, /isRooted/g, /isDeviceRooted/g, /\/system\/xbin\/su/g],
        description: 'Root detection is implemented to identify compromised devices.', cwe: '', owasp: '', masvs: 'RESILIENCE-1'
    },
    {
        id: 'emulator_detect', name: 'Emulator Detection', severity: 'secure',
        patterns: [/isEmulator/g, /Build\.FINGERPRINT.*generic/gi, /Build\.MODEL.*Emulator/gi],
        description: 'Emulator detection for runtime environment integrity checks.', cwe: '', owasp: '', masvs: 'RESILIENCE-3'
    },
    {
        id: 'antidebug', name: 'Anti-Debug Protection', severity: 'secure',
        patterns: [/isDebuggerConnected/g, /android\.os\.Debug\.isDebuggerConnected/g],
        description: 'Anti-debugging protection is implemented to resist dynamic analysis.', cwe: '', owasp: '', masvs: 'RESILIENCE-2'
    },
    {
        id: 'integrity_check', name: 'App Integrity Check', severity: 'secure',
        patterns: [/SafetyNet/g, /PlayIntegrity/g],
        description: 'Play Integrity or SafetyNet attestation verifies app has not been tampered with.', cwe: '', owasp: '', masvs: 'RESILIENCE-4'
    },
    {
        id: 'native_jni', name: 'Native JNI Code', severity: 'issue',
        patterns: [/System\.loadLibrary\s*\(/g, /System\.load\s*\(/g],
        description: 'Native code is loaded. JNI bridges may introduce memory-safety vulnerabilities.', cwe: 'CWE-120', owasp: 'M7', masvs: 'CODE-6'
    },
    {
        id: 'unsafe_native', name: 'Unsafe Native Functions', severity: 'issue',
        patterns: [/memcpy\s*\(/g, /strcpy\s*\(/g, /sprintf\s*\(/g, /gets\s*\(/g],
        description: 'Unsafe C standard library functions found. These can cause buffer overflows.', cwe: 'CWE-120', owasp: 'M7', masvs: 'CODE-6'
    },
    {
        id: 'github_token', name: 'GitHub Token Exposed', severity: 'issue',
        patterns: [/ghp_[A-Za-z0-9_]{36}/g, /gho_[A-Za-z0-9_]{36}/g, /ghs_[A-Za-z0-9_]{36}/g, /github_pat_[A-Za-z0-9_]{22,}/g],
        description: 'GitHub personal access token found. Revoke it immediately in GitHub Settings > Tokens.', cwe: 'CWE-798', owasp: 'M9', masvs: 'STORAGE-14'
    },
    {
        id: 'stripe_secret', name: 'Stripe Secret Key Exposed', severity: 'issue',
        patterns: [/sk_live_[A-Za-z0-9]{24,}/g, /sk_test_[A-Za-z0-9]{24,}/g, /rk_live_[A-Za-z0-9]{24,}/g],
        description: 'Stripe secret key found in APK. This allows full access to the payment account.', cwe: 'CWE-798', owasp: 'M9', masvs: 'STORAGE-14'
    },
    {
        id: 'slack_webhook', name: 'Slack Webhook URL', severity: 'issue',
        patterns: [/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+/g],
        description: 'Slack webhook URL exposed. Anyone can post messages to this channel.', cwe: 'CWE-798', owasp: 'M9', masvs: 'STORAGE-14'
    },
    {
        id: 'sendgrid_key', name: 'SendGrid API Key Exposed', severity: 'issue',
        patterns: [/SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}/g],
        description: 'SendGrid API key found. Attacker can send emails from your domain.', cwe: 'CWE-798', owasp: 'M9', masvs: 'STORAGE-14'
    },
    {
        id: 'mailgun_key', name: 'Mailgun API Key', severity: 'issue',
        patterns: [/key-[0-9a-zA-Z]{32}/g],
        description: 'Mailgun API key detected in the application.', cwe: 'CWE-798', owasp: 'M9', masvs: 'STORAGE-14'
    },
    {
        id: 'api_key_xml', name: 'API Key in XML Resource', severity: 'issue',
        patterns: [/google_maps_key/gi, /google_api_key/gi, /api_key.*>[A-Za-z0-9_\-]{20,}/g, /maps_api_key/gi, /facebook_app_id.*>[0-9]{10,}/g],
        description: 'API key found in XML resources (strings.xml / config). These are trivially extractable.', cwe: 'CWE-798', owasp: 'M9', masvs: 'STORAGE-14'
    },
    {
        id: 'cleartext_nsc', name: 'Cleartext Traffic in Network Security Config', severity: 'issue',
        patterns: [/cleartextTrafficPermitted\s*=\s*["']true/gi],
        description: 'Network security config explicitly allows cleartext HTTP traffic to specific domains.', cwe: 'CWE-319', owasp: 'M3', masvs: 'NETWORK-1'
    },
    {
        id: 'deeplink_handler', name: 'Custom URL Scheme Handler', severity: 'issue',
        patterns: [/android:scheme=["'][a-zA-Z][a-zA-Z0-9+.\-]*["']/g],
        description: 'Custom URL scheme registered. Verify deep link inputs are validated to prevent injection.', cwe: 'CWE-939', owasp: 'M1', masvs: 'PLATFORM-3'
    },
    {
        id: 'intent_extra_unvalidated', name: 'Unvalidated Intent Extras', severity: 'issue',
        patterns: [/getStringExtra\s*\(/g, /getIntExtra\s*\(/g, /getSerializableExtra\s*\(/g, /getParcelableExtra\s*\(/g],
        description: 'Intent extras are read without validation. Exported components receiving these may be exploitable.', cwe: 'CWE-20', owasp: 'M1', masvs: 'PLATFORM-2'
    },
    {
        id: 'shared_prefs_plain', name: 'SharedPreferences for Sensitive Data', severity: 'issue',
        patterns: [/getSharedPreferences\s*\([^)]*(?:password|token|secret|key|credential)/gi],
        description: 'SharedPreferences used to store potentially sensitive data. Use EncryptedSharedPreferences instead.', cwe: 'CWE-312', owasp: 'M2', masvs: 'STORAGE-2'
    },
    {
        id: 'tapjacking', name: 'Tapjacking Vulnerability', severity: 'issue',
        patterns: [/filterTouchesWhenObscured\s*=\s*["']?false/gi],
        description: 'Touch filtering disabled. The app may be vulnerable to tapjacking overlay attacks.', cwe: 'CWE-1021', owasp: 'M1', masvs: 'PLATFORM-9'
    },
    {
        id: 'file_mode_private', name: 'Insecure File Creation Mode', severity: 'issue',
        patterns: [/openFileOutput\s*\([^)]*,\s*(?:1|2|3)\s*\)/g, /MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE/g],
        description: 'Files created with world-readable/writable mode can be accessed by any app on the device.', cwe: 'CWE-276', owasp: 'M2', masvs: 'STORAGE-2'
    },
    {
        id: 'temp_file', name: 'Insecure Temp File Creation', severity: 'issue',
        patterns: [/File\.createTempFile\s*\(/g, /\.createTempFile\s*\(/g],
        description: 'Temp files may persist on disk with predictable names. Ensure cleanup and proper permissions.', cwe: 'CWE-377', owasp: 'M2', masvs: 'STORAGE-2'
    },
    {
        id: 'webview_content_access', name: 'WebView Content Provider Access', severity: 'issue',
        patterns: [/setAllowContentAccess\s*\(\s*true/g],
        description: 'WebView can access content:// URIs -may allow reading arbitrary app data via content providers.', cwe: 'CWE-200', owasp: 'M7', masvs: 'PLATFORM-6'
    },
    {
        id: 'content_provider_sql', name: 'Content Provider SQL Injection', severity: 'issue',
        patterns: [/query\s*\([^)]*\+[^)]*selection/gi, /rawQuery\s*\([^)]*\+/g],
        description: 'SQL query concatenates user input. Use parameterized queries (selectionArgs) to prevent SQL injection.', cwe: 'CWE-89', owasp: 'M7', masvs: 'PLATFORM-2'
    },
    {
        id: 'ordered_broadcast', name: 'Ordered Broadcast Without Permission', severity: 'issue',
        patterns: [/sendOrderedBroadcast\s*\([^,]+,\s*null/g],
        description: 'Ordered broadcast sent with null permission -any app can receive and modify the result.', cwe: 'CWE-925', owasp: 'M1', masvs: 'PLATFORM-4'
    },
    {
        id: 'clipboard_copy', name: 'Sensitive Data Copied to Clipboard', severity: 'issue',
        patterns: [/setPrimaryClip\s*\(/g],
        description: 'Data copied to clipboard is accessible to all apps. On Android < 12, background apps can read clipboard silently.', cwe: 'CWE-200', owasp: 'M2', masvs: 'STORAGE-10'
    },
    {
        id: 'insecure_deser', name: 'Insecure Deserialization', severity: 'issue',
        patterns: [/ObjectInputStream\s*\(/g, /readObject\s*\(\s*\)/g, /\.readUnshared\s*\(/g],
        description: 'Java deserialization of untrusted data can lead to remote code execution via gadget chains.', cwe: 'CWE-502', owasp: 'M7', masvs: 'PLATFORM-8'
    },
    {
        id: 'fileprovider_root', name: 'FileProvider Exposes Root Path', severity: 'issue',
        patterns: [/root-path\s*name/g, /external-path\s*name/g],
        description: 'FileProvider configuration may expose root or external paths. Verify only intended directories are shared.', cwe: 'CWE-200', owasp: 'M2', masvs: 'STORAGE-12'
    },
    {
        id: 'hardcoded_ip', name: 'Hardcoded IP Address', severity: 'issue',
        patterns: [/["'](?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)["']/g],
        description: 'Hardcoded IP address found. Use hostnames to allow certificate validation and DNS-based security.', cwe: 'CWE-798', owasp: 'M3', masvs: 'NETWORK-1'
    },
    {
        id: 'implicit_chooser', name: 'Implicit Intent Without Chooser', severity: 'issue',
        patterns: [/startActivity\s*\(\s*new\s+Intent\s*\(\s*Intent\./g],
        description: 'Implicit intent sent without Intent.createChooser(). A malicious app can register as handler to intercept data.', cwe: 'CWE-925', owasp: 'M1', masvs: 'PLATFORM-4'
    },
    {
        id: 'log_sensitive', name: 'Sensitive Data in Logs', severity: 'issue',
        patterns: [/Log\.[dievw]\s*\([^)]*(?:password|passwd|token|secret|pin|otp|credential|auth_token|session_id|access_key)/gi],
        description: 'Sensitive data (passwords, tokens, PINs) written to Android logs. Logs are readable by any app with READ_LOGS or via ADB.', cwe: 'CWE-532', owasp: 'M2', masvs: 'STORAGE-3'
    },
    {
        id: 'sms_send', name: 'SMS Sending Capability', severity: 'issue',
        patterns: [/SmsManager\.getDefault\(\)\.send/g, /sendTextMessage\s*\(/g, /sendMultipartTextMessage\s*\(/g],
        description: 'App sends SMS programmatically. If triggered by untrusted input, this enables premium SMS fraud.', cwe: 'CWE-927', owasp: 'M1', masvs: 'PLATFORM-4'
    },
    {
        id: 'webview_inject', name: 'WebView URL from External Input', severity: 'issue',
        patterns: [/\.loadUrl\s*\(\s*(?:url|uri|link|data|intent|getIntent)/gi, /\.loadData\s*\(\s*(?:html|content|data|getIntent)/gi],
        description: 'WebView loads content from a variable that may originate from untrusted input (intent, deep link). Attacker can inject javascript: URIs for XSS or file: URIs to steal data.', cwe: 'CWE-79', owasp: 'M7', masvs: 'PLATFORM-6'
    },
    {
        id: 'deeplink_data_unsafe', name: 'Deep Link Data Used Without Validation', severity: 'issue',
        patterns: [/getIntent\(\)\.getData\(\)\.get(?:Host|Path|Query|Fragment|Scheme)/g, /getIntent\(\)\.getData\(\)\.toString/g],
        description: 'URI data from deep link intent read without validation. Can enable open redirect, SSRF, or account takeover if used in navigation or API calls.', cwe: 'CWE-601', owasp: 'M1', masvs: 'PLATFORM-3'
    },
    {
        id: 'nav_deeplink_ids', name: 'Jetpack Navigation Deep-Link Intent-Extra Handling', severity: 'issue',
        patterns: [/android-support-nav:controller:deepLink(?:Ids|Args|Extras)/g, /NavController[\s\S]{0,60}?\.handleDeepLink\s*\(/g, /findNavController\s*\([^)]*\)[\s\S]{0,60}?\.handleDeepLink\s*\(/g],
        description: 'App uses Jetpack Navigation’s Intent-extra deep-link mechanism (NavController.handleDeepLink). The deepLinkIds/deepLinkArgs/deepLinkExtras extras are trusted from whatever Intent reaches the NavHost’s activity — they are not scoped to the app’s own intent-filter data URIs. If an exported activity hosts this NavController without stripping these extras first, any co-installed app can force navigation to arbitrary destinations by their numeric resource ID, bypassing intended start-destination gating (e.g. login/profile screens). See "Jetpack Navigation Deep-Link Injection" below if this app also declares an exported activity without a permission.', cwe: 'CWE-284', owasp: 'M1', masvs: 'PLATFORM-3'
    },
    {
        id: 'dynamic_receiver', name: 'Dynamic Broadcast Receiver (Potentially Exported)', severity: 'issue',
        patterns: [/registerReceiver\s*\([^)]*(?:new\s+IntentFilter|filter)/g],
        description: 'Dynamically registered BroadcastReceiver. On Android 14+, receivers must specify RECEIVER_NOT_EXPORTED or RECEIVER_EXPORTED flag. Missing flag defaults to exported.', cwe: 'CWE-926', owasp: 'M1', masvs: 'PLATFORM-4'
    },
    {
        id: 'classloader_rce', name: 'Dynamic Class Loading (Code Execution Risk)', severity: 'issue',
        patterns: [/new\s+DexClassLoader\s*\(/g, /new\s+PathClassLoader\s*\(/g, /new\s+URLClassLoader\s*\(/g, /InMemoryDexClassLoader/g],
        description: 'Classes loaded dynamically from external paths. If the loaded code path is attacker-controllable, this leads to arbitrary code execution.', cwe: 'CWE-94', owasp: 'M7', masvs: 'RESILIENCE-9'
    },
    {
        id: 'reflect_invoke', name: 'Reflective Method Invocation', severity: 'issue',
        patterns: [/\.invoke\s*\(\s*[^)]*getMethod/g, /getDeclaredMethod\s*\([^)]*\)\.invoke/g],
        description: 'Method invoked via reflection. If the class/method name comes from untrusted input, this can execute arbitrary code.', cwe: 'CWE-470', owasp: 'M7', masvs: 'CODE-6'
    },
    {
        id: 'provider_openfile', name: 'Content Provider openFile (Path Traversal Risk)', severity: 'issue',
        patterns: [/openFile\s*\([^)]*Uri[^)]*\)/g],
        description: 'Content Provider implements openFile(). Without proper path canonicalization, "../" in URIs can read arbitrary files from the app sandbox.', cwe: 'CWE-22', owasp: 'M2', masvs: 'PLATFORM-2'
    },
    {
        id: 'pending_implicit_full', name: 'Mutable PendingIntent with Empty Intent', severity: 'issue',
        patterns: [/PendingIntent\.get(?:Activity|Service|Broadcast)\s*\([^)]*new\s+Intent\s*\(\s*\)/g, /PendingIntent\.get(?:Activity|Service|Broadcast)\s*\([^)]*FLAG_MUTABLE/g],
        description: 'PendingIntent created with mutable flag or empty base intent. Attacker app can fill in the intent to hijack the operation and steal data.', cwe: 'CWE-927', owasp: 'M1', masvs: 'PLATFORM-1'
    },
    {
        id: 'prefs_sensitive_store', name: 'Credentials Stored in SharedPreferences', severity: 'issue',
        patterns: [/\.edit\(\)\.put(?:String|Int|Boolean)\s*\([^)]*(?:password|token|secret|pin|session|auth_key|access_token|refresh_token)/gi],
        description: 'Sensitive credentials written to SharedPreferences (plain XML on disk). Use EncryptedSharedPreferences or Android Keystore.', cwe: 'CWE-312', owasp: 'M2', masvs: 'STORAGE-2'
    },
    {
        id: 'fragment_inject', name: 'Fragment Injection via Intent Extras', severity: 'issue',
        patterns: [/getStringExtra\s*\(\s*["']:android:show_fragment["']/g, /PreferenceActivity/g],
        description: 'Exported activity extending PreferenceActivity is vulnerable to fragment injection. Attacker can load arbitrary fragments including non-exported ones.', cwe: 'CWE-470', owasp: 'M1', masvs: 'PLATFORM-2'
    },
    {
        id: 'intent_redir', name: 'Intent Redirection (Access Non-Exported Components)', severity: 'issue',
        patterns: [/startActivity\s*\(\s*\(?Intent\)?\s*get(?:Parcelable|Serializable)Extra/g, /startActivity\s*\([^)]*getParcelableExtra\s*\(/g, /startService\s*\([^)]*getParcelableExtra/g],
        description: 'Activity/Service started from an Intent received via extras. Attacker can craft an intent pointing to non-exported components, bypassing access controls.', cwe: 'CWE-926', owasp: 'M1', masvs: 'PLATFORM-1'
    },
    {
        id: 'provider_query_exposed', name: 'Content Provider Query Without Permission Check', severity: 'issue',
        patterns: [/\.query\s*\(\s*uri/gi, /getContentResolver\(\)\.query/g],
        description: 'Content resolver query executed. If the target provider is exported without permissions, any app can read its data (contacts, messages, app data).', cwe: 'CWE-200', owasp: 'M2', masvs: 'PLATFORM-2'
    },
    {
        id: 'math_random_security', name: 'Math.random() for Security Token', severity: 'issue',
        patterns: [/Math\.random\s*\(\s*\).*(?:token|key|nonce|salt|iv|seed|otp|code|pin)/gi, /Random\s*\(\s*\).*(?:token|key|nonce|otp|pin)/gi],
        description: 'Predictable random generator used to create security tokens. Use SecureRandom for all cryptographic and authentication-related randomness.', cwe: 'CWE-330', owasp: 'M5', masvs: 'CRYPTO-6'
    },
    {
        id: 'rsa_no_padding', name: 'RSA Without Padding', severity: 'issue',
        patterns: [/Cipher\.getInstance\s*\(\s*["']RSA[^"']*\/NoPadding/gi],
        description: 'RSA used without OAEP padding. Textbook RSA is vulnerable to chosen-ciphertext attacks. Use RSA/ECB/OAEPWithSHA-256AndMGF1Padding.', cwe: 'CWE-780', owasp: 'M5', masvs: 'CRYPTO-3'
    },
    {
        id: 'cbc_padding', name: 'CBC with PKCS Padding (Padding Oracle)', severity: 'issue',
        patterns: [/Cipher\.getInstance\s*\(\s*["'][^"']*\/CBC\/PKCS5Padding/gi, /Cipher\.getInstance\s*\(\s*["'][^"']*\/CBC\/PKCS7Padding/gi],
        description: 'CBC mode with PKCS5/PKCS7 padding is vulnerable to padding oracle attacks. Use AES/GCM/NoPadding for authenticated encryption.', cwe: 'CWE-649', owasp: 'M5', masvs: 'CRYPTO-3'
    },
    {
        id: 'weak_rc4', name: 'Weak Cipher (RC4/Blowfish)', severity: 'issue',
        patterns: [/Cipher\.getInstance\s*\(\s*["'](?:RC2|RC4|ARCFOUR|Blowfish)/gi],
        description: 'RC4/Blowfish are deprecated ciphers with known weaknesses. Use AES-256-GCM instead.', cwe: 'CWE-327', owasp: 'M5', masvs: 'CRYPTO-3'
    },
    {
        id: 'weak_md4', name: 'Weak Hash (MD4)', severity: 'issue',
        patterns: [/MessageDigest\.getInstance\s*\(\s*["']MD4/gi],
        description: 'MD4 is completely broken. Collisions can be found in milliseconds. Use SHA-256 or SHA-3.', cwe: 'CWE-327', owasp: 'M5', masvs: 'CRYPTO-4'
    },
    {
        id: 'webview_debug', name: 'WebView Debugging Enabled', severity: 'issue',
        patterns: [/setWebContentsDebuggingEnabled\s*\(\s*true/g],
        description: 'WebView remote debugging is enabled. Attacker on same network can inspect WebView contents via chrome://inspect. Disable in production.', cwe: 'CWE-489', owasp: 'M1', masvs: 'RESILIENCE-2'
    },
    {
        id: 'no_screenshot_protect', name: 'No Screenshot Protection (FLAG_SECURE)', severity: 'issue',
        patterns: [/FLAG_SECURE/g],
        description: 'FLAG_SECURE is used to prevent screenshots and recent-app thumbnails from leaking sensitive UI content.', cwe: 'CWE-200', owasp: 'M2', masvs: 'STORAGE-9'
    },
    {
        id: 'hidden_ui', name: 'Hidden UI Elements (Data Leak)', severity: 'issue',
        patterns: [/setVisibility\s*\(\s*View\.GONE\s*\)/g, /setVisibility\s*\(\s*View\.INVISIBLE\s*\)/g],
        description: 'UI elements hidden with GONE/INVISIBLE may still hold sensitive data in memory. Attacker can reveal them via layout inspection.', cwe: 'CWE-200', owasp: 'M2', masvs: 'STORAGE-7'
    },
    {
        id: 'jackson_deser', name: 'Jackson Default Typing (Deserialization)', severity: 'issue',
        patterns: [/enableDefaultTyping\s*\(/g, /activateDefaultTyping\s*\(/g],
        description: 'Jackson ObjectMapper with default typing enabled allows arbitrary class instantiation from JSON input, leading to RCE.', cwe: 'CWE-502', owasp: 'M7', masvs: 'PLATFORM-8'
    },
    {
        id: 'download_mgr', name: 'Download Manager Usage', severity: 'issue',
        patterns: [/getSystemService\s*\(\s*[^)]*DOWNLOAD_SERVICE/g, /DownloadManager\.Request\s*\(/g],
        description: 'DownloadManager saves files to public storage by default. Downloaded files can be read or tampered with by other apps.', cwe: 'CWE-276', owasp: 'M2', masvs: 'STORAGE-2'
    },
    {
        id: 'clipboard_listen', name: 'Clipboard Listener', severity: 'issue',
        patterns: [/OnPrimaryClipChangedListener/g, /addPrimaryClipChangedListener/g],
        description: 'App listens to clipboard changes. Can capture passwords, OTPs, and sensitive data copied by the user from other apps.', cwe: 'CWE-200', owasp: 'M2', masvs: 'STORAGE-10'
    },
    {
        id: 'debug_build', name: 'Debug Build Flag Enabled', severity: 'issue',
        patterns: [/BuildConfig\.DEBUG\s*==\s*true/g, /BuildConfig\.DEBUG\s*\)/g],
        description: 'Code checks or relies on BuildConfig.DEBUG. If debug flag is left true in release builds, debug code paths remain active.', cwe: 'CWE-489', owasp: 'M9', masvs: 'CODE-5'
    },
    {
        id: 'world_readwrite', name: 'World Read+Write File Mode', severity: 'issue',
        patterns: [/openFileOutput\s*\([^)]*,\s*3\s*\)/g],
        description: 'File created with mode 3 (world-readable + world-writable). Any app on the device can read and modify this file.', cwe: 'CWE-276', owasp: 'M2', masvs: 'STORAGE-2'
    },
    {
        id: 'frida_detect', name: 'Frida Detection', severity: 'issue',
        patterns: [/fridaserver/gi, /27047/g, /LIBFRIDA/g, /frida-agent/gi],
        description: 'Anti-tampering check for Frida instrumentation framework. Presence suggests the app has runtime protection.', cwe: '', owasp: '', masvs: 'RESILIENCE-4'
    },
    {
        id: 'webview_sdcard', name: 'WebView Loads from External Storage', severity: 'issue',
        patterns: [/loadUrl\s*\([^)]*getExternalStorageDirectory/g, /loadUrl\s*\([^)]*getExternalFilesDir/g],
        description: 'WebView loads HTML from external storage. Any app with storage permission can replace the HTML with malicious content.', cwe: 'CWE-749', owasp: 'M7', masvs: 'PLATFORM-6'
    },
    {
        id: 'slack_token', name: 'Slack Token', severity: 'issue',
        patterns: [/xox[baprs]-[0-9a-zA-Z]{10,48}/g],
        description: 'Slack API token found. Allows reading messages, posting, and accessing workspace data.', cwe: 'CWE-798', owasp: 'M9', masvs: 'STORAGE-14'
    },
    {
        id: 'fb_access_token', name: 'Facebook Access Token', severity: 'issue',
        patterns: [/EAACEdEose0cBA[0-9A-Za-z]+/g],
        description: 'Facebook access token found. Grants access to user profile, posts, and connected apps.', cwe: 'CWE-798', owasp: 'M9', masvs: 'STORAGE-14'
    },
    {
        id: 'gcp_oauth_token', name: 'Google OAuth Access Token', severity: 'issue',
        patterns: [/ya29\.[0-9A-Za-z\-_]+/g],
        description: 'Google OAuth access token embedded in code. These tokens grant API access to Google services.', cwe: 'CWE-798', owasp: 'M9', masvs: 'STORAGE-14'
    },
    {
        id: 'gcp_oauth_client', name: 'Google OAuth Client ID', severity: 'issue',
        patterns: [/[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com/g],
        description: 'Google OAuth client ID found. Combined with a secret, this enables impersonating the app for OAuth flows.', cwe: 'CWE-200', owasp: 'M9', masvs: 'STORAGE-14'
    },
    {
        id: 'gcp_service_account', name: 'GCP Service Account Key', severity: 'issue',
        patterns: [/"type"\s*:\s*"service_account"/g],
        description: 'Google Cloud service account key file detected. Full access to GCP resources tied to this account.', cwe: 'CWE-798', owasp: 'M9', masvs: 'STORAGE-14'
    },
    {
        id: 'password_in_url', name: 'Credentials in URL', severity: 'issue',
        patterns: [/[a-zA-Z]{3,10}:\/\/[^\s:@]{3,20}:[^\s:@]{3,20}@.{1,100}/g],
        description: 'URL contains embedded username:password. These are logged in browser history, server logs, and proxy logs.', cwe: 'CWE-522', owasp: 'M9', masvs: 'STORAGE-14'
    },
    {
        id: 'square_token', name: 'Square Payment Token', severity: 'issue',
        patterns: [/sq0atp-[0-9A-Za-z\-_]{22}/g, /sq0csp-[0-9A-Za-z\-_]{43}/g],
        description: 'Square payment API token found. Allows processing transactions on the merchant account.', cwe: 'CWE-798', owasp: 'M9', masvs: 'STORAGE-14'
    },
    {
        id: 'telegram_bot', name: 'Telegram Bot Token', severity: 'issue',
        patterns: [/[0-9]{5,10}:AA[0-9A-Za-z\-_]{33}/g],
        description: 'Telegram bot API token. Allows sending messages, reading updates, and controlling the bot.', cwe: 'CWE-798', owasp: 'M9', masvs: 'STORAGE-14'
    },
    {
        id: 'aws_secret', name: 'AWS Secret Access Key', severity: 'issue',
        patterns: [/(?:aws|AWS).*['"][0-9a-zA-Z\/+]{40}['"]/g],
        description: 'AWS secret access key found near an AWS context string. Full programmatic access to AWS resources.', cwe: 'CWE-798', owasp: 'M9', masvs: 'STORAGE-14'
    },
    {
        id: 'mailchimp_key', name: 'MailChimp API Key', severity: 'issue',
        patterns: [/[0-9a-f]{32}-us[0-9]{1,2}/g],
        description: 'MailChimp API key found. Allows managing email campaigns and subscriber lists.', cwe: 'CWE-798', owasp: 'M9', masvs: 'STORAGE-14'
    },
    {
        id: 'paypal_token', name: 'PayPal/Braintree Token', severity: 'issue',
        patterns: [/access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}/g],
        description: 'PayPal/Braintree production access token. Enables payment processing on the merchant account.', cwe: 'CWE-798', owasp: 'M9', masvs: 'STORAGE-14'
    },
    {
        id: 'pgp_private', name: 'PGP Private Key', severity: 'issue',
        patterns: [/-----BEGIN PGP PRIVATE KEY BLOCK-----/g],
        description: 'PGP private key block found in the app. Allows decrypting messages and forging signatures.', cwe: 'CWE-321', owasp: 'M9', masvs: 'CRYPTO-1'
    },
    {
        id: 'ssh_private', name: 'SSH/DSA Private Key', severity: 'issue',
        patterns: [/-----BEGIN DSA PRIVATE KEY-----/g, /-----BEGIN OPENSSH PRIVATE KEY-----/g],
        description: 'SSH private key embedded in the app. Allows authenticating to servers as the key owner.', cwe: 'CWE-321', owasp: 'M9', masvs: 'CRYPTO-1'
    },
    {id:'apx_algolia_admin_key_1',name:"algolia_admin_key_1",severity:'issue',
     patterns:[new RegExp("algolia[_-]?admin[_-]?key[_-]?1(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: algolia_admin_key_1. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_algolia_admin_key_2',name:"algolia_admin_key_2",severity:'issue',
     patterns:[new RegExp("algolia[_-]?admin[_-]?key[_-]?2(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: algolia_admin_key_2. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_algolia_admin_key_mcm',name:"algolia_admin_key_mcm",severity:'issue',
     patterns:[new RegExp("algolia[_-]?admin[_-]?key[_-]?mcm(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: algolia_admin_key_mcm. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_algolia_api_key',name:"algolia_api_key",severity:'issue',
     patterns:[new RegExp("algolia[_-]?api[_-]?key(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: algolia_api_key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_algolia_api_key_mcm',name:"algolia_api_key_mcm",severity:'issue',
     patterns:[new RegExp("algolia[_-]?api[_-]?key[_-]?mcm(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: algolia_api_key_mcm. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_algolia_api_key_search',name:"algolia_api_key_search",severity:'issue',
     patterns:[new RegExp("algolia[_-]?api[_-]?key[_-]?search(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: algolia_api_key_search. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_algolia_search_api_key',name:"algolia_search_api_key",severity:'issue',
     patterns:[new RegExp("algolia[_-]?search[_-]?api[_-]?key(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: algolia_search_api_key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_algolia_search_key',name:"algolia_search_key",severity:'issue',
     patterns:[new RegExp("algolia[_-]?search[_-]?key(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: algolia_search_key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_algolia_search_key_1',name:"algolia_search_key_1",severity:'issue',
     patterns:[new RegExp("algolia[_-]?search[_-]?key[_-]?1(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: algolia_search_key_1. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_algoliaadminkey_1',name:"Algoliaadminkey - 1",severity:'issue',
     patterns:[new RegExp("(?:algolia).{0,40}\\b([A-Z0-9]{10})\\b", 'gi')],
     description:'Detected sensitive pattern: Algoliaadminkey - 1. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_algoliaadminkey_2',name:"Algoliaadminkey - 2",severity:'issue',
     patterns:[new RegExp("(?:algolia).{0,40}\\b([a-zA-Z0-9]{32})\\b", 'gi')],
     description:'Detected sensitive pattern: Algoliaadminkey - 2. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_amazon_sns_topic',name:"Amazon SNS Topic",severity:'issue',
     patterns:[new RegExp("arn:aws:sns:[a-z0-9\\-]+:[0-9]+:[A-Za-z0-9\\-_]+", 'gi')],
     description:'Detected sensitive pattern: Amazon SNS Topic. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_artifacts_aws_access_key_id',name:"artifacts_aws_access_key_id",severity:'issue',
     patterns:[new RegExp("artifacts[_-]?aws[_-]?access[_-]?key[_-]?id(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: artifacts_aws_access_key_id. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_artifacts_aws_secret_access_key',name:"artifacts_aws_secret_access_key",severity:'issue',
     patterns:[new RegExp("artifacts[_-]?aws[_-]?secret[_-]?access[_-]?key(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: artifacts_aws_secret_access_key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_auth0_api_clientsecret',name:"auth0_api_clientsecret",severity:'issue',
     patterns:[new RegExp("auth0[_-]?api[_-]?clientsecret(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: auth0_api_clientsecret. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_auth0_client_secret',name:"auth0_client_secret",severity:'issue',
     patterns:[new RegExp("auth0[_-]?client[_-]?secret(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: auth0_client_secret. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_auth0managementapitoken',name:"Auth0managementapitoken",severity:'issue',
     patterns:[new RegExp("(?:auth0).{0,40}\\b(ey[a-zA-Z0-9._-]+)\\b", 'gi')],
     description:'Detected sensitive pattern: Auth0managementapitoken. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_auth0oauth_1',name:"Auth0oauth - 1",severity:'issue',
     patterns:[new RegExp("(?:auth0).{0,40}\\b([a-zA-Z0-9_-]{32,60})\\b", 'gi')],
     description:'Detected sensitive pattern: Auth0oauth - 1. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_1',name:"Aws - 1",severity:'issue',
     patterns:[new RegExp("\\b((?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16})\\b", 'gi')],
     description:'Detected sensitive pattern: Aws - 1. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_access',name:"aws_access",severity:'issue',
     patterns:[new RegExp("aws[_-]?access(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: aws_access. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_access_key',name:"aws_access_key",severity:'issue',
     patterns:[new RegExp("aws[_-]?access[_-]?key(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: aws_access_key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_access_key_id_1',name:"aws_access_key_id - 1",severity:'issue',
     patterns:[new RegExp("aws[_-]?access[_-]?key[_-]?id(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: aws_access_key_id - 1. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_access_key_id_value',name:"AWS Access Key ID Value",severity:'issue',
     // Case-SENSITIVE ('g' only): real AWS key IDs are always fully uppercase. The
     // previous 'gi' flag matched mixed-case runs (e.g. "ASIAAAAAUMOUw0OhIZQg") that
     // AWS never issues -- almost always a coincidental hit on binary-derived text.
     patterns:[new RegExp("(A3T[A-Z0-9]|AKIA|AGPA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}", 'g')],
     description:'Detected sensitive pattern: AWS Access Key ID Value. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_api_gateway',name:"AWS API Gateway",severity:'issue',
     patterns:[new RegExp("[0-9a-z]+.execute-api.[0-9a-z._-]+.amazonaws.com", 'gi')],
     description:'Detected sensitive pattern: AWS API Gateway. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_api_key',name:"AWS API Key",severity:'issue',
     patterns:[new RegExp("AKIA[0-9A-Z]{16}", 'g')],
     description:'Detected sensitive pattern: AWS API Key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_appsync_graphql_key',name:"AWS AppSync GraphQL Key",severity:'issue',
     patterns:[new RegExp("da2-[a-z0-9]{26}", 'gi')],
     description:'Detected sensitive pattern: AWS AppSync GraphQL Key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_arn',name:"AWS ARN",severity:'issue',
     patterns:[new RegExp("arn:aws:[a-z0-9\\-]+:[a-z]{2}-[a-z]+-[0-9]+:[0-9]+:.+", 'gi')],
     description:'Detected sensitive pattern: AWS ARN. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_client_id',name:"AWS client ID",severity:'issue',
     // Case-sensitive -- see apx_aws_access_key_id_value above.
     patterns:[new RegExp("(A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}", 'g')],
     description:'Detected sensitive pattern: AWS client ID. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_config_accesskeyid',name:"aws_config_accesskeyid",severity:'issue',
     patterns:[new RegExp("aws[_-]?config[_-]?accesskeyid(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: aws_config_accesskeyid. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_config_secretaccesskey',name:"aws_config_secretaccesskey",severity:'issue',
     patterns:[new RegExp("aws[_-]?config[_-]?secretaccesskey(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: aws_config_secretaccesskey. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_cred_file_info',name:"AWS cred file info",severity:'issue',
     patterns:[new RegExp("(aws_access_key_id|aws_secret_access_key)", 'gi')],
     description:'Detected sensitive pattern: AWS cred file info. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_ec2_external',name:"AWS EC2 External",severity:'issue',
     patterns:[new RegExp("ec2-[0-9a-z._-]+.compute(-1)?.amazonaws.com", 'gi')],
     description:'Detected sensitive pattern: AWS EC2 External. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_ec2_internal',name:"AWS EC2 Internal",severity:'issue',
     patterns:[new RegExp("[0-9a-z._-]+.compute(-1)?.internal", 'gi')],
     description:'Detected sensitive pattern: AWS EC2 Internal. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_elasticcache',name:"AWS ElasticCache",severity:'issue',
     patterns:[new RegExp("[0-9a-z._-]+.cache.amazonaws.com", 'gi')],
     description:'Detected sensitive pattern: AWS ElasticCache. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_elb',name:"AWS ELB",severity:'issue',
     patterns:[new RegExp("[0-9a-z._-]+.elb.amazonaws.com", 'gi')],
     description:'Detected sensitive pattern: AWS ELB. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_key',name:"aws_key",severity:'issue',
     patterns:[new RegExp("aws[_-]?key(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: aws_key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_mws_id',name:"AWS MWS ID",severity:'issue',
     patterns:[new RegExp("mzn\\\\.mws\\\\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", 'gi')],
     description:'Detected sensitive pattern: AWS MWS ID. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_mws_key',name:"aws_mws_key",severity:'issue',
     patterns:[new RegExp("aws[_-]?mws[_-]?key(=|=|:|:)", 'gi')],
     description:'Detected sensitive pattern: aws_mws_key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_patterns',name:"aws_patterns",severity:'issue',
     patterns:[new RegExp("(?:accesskeyid|secretaccesskey|aws_access_key_id|aws_secret_access_key)", 'gi')],
     description:'Detected sensitive pattern: aws_patterns. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_rds',name:"AWS RDS",severity:'issue',
     patterns:[new RegExp("[0-9a-z._-]+.rds.amazonaws.com", 'gi')],
     description:'Detected sensitive pattern: AWS RDS. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_s3_bucket',name:"aws_s3_bucket",severity:'issue',
     patterns:[new RegExp("s3[_-]?bucket(=|=|:|:)", 'gi')],
     description:'Detected sensitive pattern: aws_s3_bucket. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_s3_endpoint',name:"aws_s3_endpoint",severity:'issue',
     patterns:[new RegExp("s3[_-]?endpoint(=|=|:|:)", 'gi')],
     description:'Detected sensitive pattern: aws_s3_endpoint. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_s3_url',name:"aws_s3_url",severity:'issue',
     patterns:[new RegExp("s3[_-]?url(=|=|:|:)", 'gi')],
     description:'Detected sensitive pattern: aws_s3_url. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_s3_website',name:"aws_s3_website",severity:'issue',
     patterns:[new RegExp("s3[_-]?website(=|=|:|:)", 'gi')],
     description:'Detected sensitive pattern: aws_s3_website. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_secret',name:"aws_secret",severity:'issue',
     patterns:[new RegExp("aws[_-]?secret(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: aws_secret. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_secret_access_key',name:"aws_secret_access_key",severity:'issue',
     patterns:[new RegExp("aws[_-]?secret[_-]?access[_-]?key(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: aws_secret_access_key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_secret_access_key_value',name:"AWS Secret Access Key Value",severity:'issue',
     patterns:[new RegExp("aws_secret_access_key", 'gi')],
     description:'Detected sensitive pattern: AWS Secret Access Key Value. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_secret_key',name:"aws_secret_key",severity:'issue',
     patterns:[new RegExp("aws[_-]?secret[_-]?key(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: aws_secret_key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_secrets',name:"aws_secrets",severity:'issue',
     patterns:[new RegExp("aws[_-]?secrets(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: aws_secrets. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_ses_access_key_id',name:"aws_ses_access_key_id",severity:'issue',
     patterns:[new RegExp("aws[_-]?ses[_-]?access[_-]?key[_-]?id(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: aws_ses_access_key_id. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_aws_ses_secret_access_key',name:"aws_ses_secret_access_key",severity:'issue',
     patterns:[new RegExp("aws[_-]?ses[_-]?secret[_-]?access[_-]?key(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: aws_ses_secret_access_key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_awsaccesskeyid',name:"awsaccesskeyid",severity:'issue',
     patterns:[new RegExp("awsaccesskeyid(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: awsaccesskeyid. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_awscn_access_key_id',name:"awscn_access_key_id",severity:'issue',
     patterns:[new RegExp("awscn[_-]?access[_-]?key[_-]?id(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: awscn_access_key_id. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_awscn_secret_access_key',name:"awscn_secret_access_key",severity:'issue',
     patterns:[new RegExp("awscn[_-]?secret[_-]?access[_-]?key(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: awscn_secret_access_key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_awssecretkey',name:"awssecretkey",severity:'issue',
     patterns:[new RegExp("awssecretkey(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: awssecretkey. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_bitly_secret_key',name:"Bitly Secret Key",severity:'issue',
     patterns:[new RegExp("R_[0-9a-f]{32}", 'gi')],
     description:'Detected sensitive pattern: Bitly Secret Key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_bitlyaccesstoken',name:"Bitlyaccesstoken",severity:'issue',
     patterns:[new RegExp("(?:bitly).{0,40}\\b([a-zA-Z-0-9]{40})\\b", 'gi')],
     description:'Detected sensitive pattern: Bitlyaccesstoken. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_bucketeer_aws_access_key_id',name:"bucketeer_aws_access_key_id",severity:'issue',
     patterns:[new RegExp("bucketeer[_-]?aws[_-]?access[_-]?key[_-]?id(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: bucketeer_aws_access_key_id. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_bucketeer_aws_secret_access_key',name:"bucketeer_aws_secret_access_key",severity:'issue',
     patterns:[new RegExp("bucketeer[_-]?aws[_-]?secret[_-]?access[_-]?key(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: bucketeer_aws_secret_access_key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_bundlesize_github_token',name:"bundlesize_github_token",severity:'issue',
     patterns:[new RegExp("bundlesize[_-]?github[_-]?token(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: bundlesize_github_token. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_cloudinary_basic_auth',name:"Cloudinary Basic Auth",severity:'issue',
     patterns:[new RegExp("cloudinary:\\/\\/[0-9]{15}:[0-9A-Za-z]+@[a-z]+", 'gi')],
     description:'Detected sensitive pattern: Cloudinary Basic Auth. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_cloudinary_credentials',name:"Cloudinary Credentials",severity:'issue',
     patterns:[new RegExp("cloudinary://[0-9]+:[A-Za-z0-9\\-_\\.]+@[A-Za-z0-9\\-_\\.]+", 'gi')],
     description:'Detected sensitive pattern: Cloudinary Credentials. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_cloudinary_url',name:"cloudinary_url",severity:'issue',
     patterns:[new RegExp("cloudinary[_-]?url(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: cloudinary_url. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_cloudinary_url_staging',name:"cloudinary_url_staging",severity:'issue',
     patterns:[new RegExp("cloudinary[_-]?url[_-]?staging(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: cloudinary_url_staging. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_danger_github_api_token',name:"danger_github_api_token",severity:'issue',
     patterns:[new RegExp("danger[_-]?github[_-]?api[_-]?token(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: danger_github_api_token. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_datadog_api_key',name:"datadog_api_key",severity:'issue',
     patterns:[new RegExp("datadog[_-]?api[_-]?key(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: datadog_api_key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_datadog_app_key',name:"datadog_app_key",severity:'issue',
     patterns:[new RegExp("datadog[_-]?app[_-]?key(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: datadog_app_key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_datadogtoken_1',name:"Datadogtoken - 1",severity:'issue',
     patterns:[new RegExp("(?:datadog).{0,40}\\b([a-zA-Z-0-9]{32})\\b", 'gi')],
     description:'Detected sensitive pattern: Datadogtoken - 1. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_datadogtoken_2',name:"Datadogtoken - 2",severity:'issue',
     patterns:[new RegExp("(?:datadog).{0,40}\\b([a-zA-Z-0-9]{40})\\b", 'gi')],
     description:'Detected sensitive pattern: Datadogtoken - 2. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_ddgc_github_token',name:"ddgc_github_token",severity:'issue',
     patterns:[new RegExp("ddgc[_-]?github[_-]?token(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: ddgc_github_token. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_digitalocean_access_token',name:"digitalocean_access_token",severity:'issue',
     patterns:[new RegExp("digitalocean[_-]?access[_-]?token(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: digitalocean_access_token. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_digitalocean_ssh_key_body',name:"digitalocean_ssh_key_body",severity:'issue',
     patterns:[new RegExp("digitalocean[_-]?ssh[_-]?key[_-]?body(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: digitalocean_ssh_key_body. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_digitalocean_ssh_key_ids',name:"digitalocean_ssh_key_ids",severity:'issue',
     patterns:[new RegExp("digitalocean[_-]?ssh[_-]?key[_-]?ids(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: digitalocean_ssh_key_ids. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_digitaloceantoken',name:"Digitaloceantoken",severity:'issue',
     patterns:[new RegExp("(?:digitalocean).{0,40}\\b([A-Za-z0-9_-]{64})\\b", 'gi')],
     description:'Detected sensitive pattern: Digitaloceantoken. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_env_github_oauth_token',name:"env_github_oauth_token",severity:'issue',
     patterns:[new RegExp("env[_-]?github[_-]?oauth[_-]?token(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: env_github_oauth_token. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_env_heroku_api_key',name:"env_heroku_api_key",severity:'issue',
     patterns:[new RegExp("env[_-]?heroku[_-]?api[_-]?key(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: env_heroku_api_key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_eureka_awssecretkey',name:"eureka_awssecretkey",severity:'issue',
     patterns:[new RegExp("eureka[_-]?awssecretkey(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: eureka_awssecretkey. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_facebook_access_token',name:"Facebook Access Token",severity:'issue',
     patterns:[new RegExp("EAACEdEose0cBA[0-9A-Za-z]+", 'gi')],
     description:'Detected sensitive pattern: Facebook Access Token. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_facebook_clientid',name:"Facebook ClientID",severity:'issue',
     patterns:[new RegExp("[fF][aA][cC][eE][bB][oO][oO][kK](.{0,20})?[''\"][0-9]{13,17}", 'gi')],
     description:'Detected sensitive pattern: Facebook ClientID. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_facebook_oauth',name:"Facebook OAuth",severity:'issue',
     patterns:[new RegExp("[fF][aA][cC][eE][bB][oO][oO][kK].*[''|\"][0-9a-f]{32}[''|\"]", 'gi')],
     description:'Detected sensitive pattern: Facebook OAuth. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_facebookoauth',name:"Facebookoauth",severity:'issue',
     patterns:[new RegExp("(?:facebook).{0,40}\\b([A-Za-z0-9]{32})\\b", 'gi')],
     description:'Detected sensitive pattern: Facebookoauth. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_firebase',name:"Firebase",severity:'issue',
     patterns:[new RegExp("[a-z0-9.-]+\\.firebaseio\\.com", 'gi')],
     description:'Detected sensitive pattern: Firebase. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_firebase_api_json',name:"firebase_api_json",severity:'issue',
     patterns:[new RegExp("firebase[_-]?api[_-]?json(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: firebase_api_json. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_firebase_api_token',name:"firebase_api_token",severity:'issue',
     patterns:[new RegExp("firebase[_-]?api[_-]?token(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: firebase_api_token. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_firebase_database_detect_1',name:"Firebase Database Detect - 1",severity:'issue',
     patterns:[new RegExp("[a-z0-9.-]+\\.firebaseio\\.com", 'gi')],
     description:'Detected sensitive pattern: Firebase Database Detect - 1. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_firebase_database_detect_2',name:"Firebase Database Detect - 2",severity:'issue',
     patterns:[new RegExp("[a-z0-9.-]+\\.firebaseapp\\.com", 'gi')],
     description:'Detected sensitive pattern: Firebase Database Detect - 2. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_firebase_key',name:"firebase_key",severity:'issue',
     patterns:[new RegExp("firebase[_-]?key(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: firebase_key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_firebase_project_develop',name:"firebase_project_develop",severity:'issue',
     patterns:[new RegExp("firebase[_-]?project[_-]?develop(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: firebase_project_develop. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_firebase_token',name:"firebase_token",severity:'issue',
     patterns:[new RegExp("firebase[_-]?token(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: firebase_token. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_generic_1707',name:"Generic - 1707",severity:'issue',
     patterns:[new RegExp("[a-z0-9.-]+\\.s3-[a-z0-9-]\\.amazonaws\\.com", 'gi')],
     description:'Detected sensitive pattern: Generic - 1707. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_generic_1710',name:"Generic - 1710",severity:'issue',
     patterns:[new RegExp("algolia_api_key", 'gi')],
     description:'Detected sensitive pattern: Generic - 1710. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_generic_1713',name:"Generic - 1713",severity:'issue',
     patterns:[new RegExp("azure_tenant", 'gi')],
     description:'Detected sensitive pattern: Generic - 1713. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_generic_1714',name:"Generic - 1714",severity:'issue',
     patterns:[new RegExp("bitly_access_token", 'gi')],
     description:'Detected sensitive pattern: Generic - 1714. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_generic_1719',name:"Generic - 1719",severity:'issue',
     patterns:[new RegExp("datadog_api_key", 'gi')],
     description:'Detected sensitive pattern: Generic - 1719. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_generic_1723',name:"Generic - 1723",severity:'issue',
     patterns:[new RegExp("facebook_appsecret", 'gi')],
     description:'Detected sensitive pattern: Generic - 1723. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_generic_1724',name:"Generic - 1724",severity:'issue',
     patterns:[new RegExp("facebook_access_token", 'gi')],
     description:'Detected sensitive pattern: Generic - 1724. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_generic_1725',name:"Generic - 1725",severity:'issue',
     patterns:[new RegExp("firebase_custom_token", 'gi')],
     description:'Detected sensitive pattern: Generic - 1725. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_generic_1726',name:"Generic - 1726",severity:'issue',
     patterns:[new RegExp("firebase_id_token", 'gi')],
     description:'Detected sensitive pattern: Generic - 1726. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_generic_1727',name:"Generic - 1727",severity:'issue',
     patterns:[new RegExp("github_client", 'gi')],
     description:'Detected sensitive pattern: Generic - 1727. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_generic_1728',name:"Generic - 1728",severity:'issue',
     patterns:[new RegExp("github_ssh_key", 'gi')],
     description:'Detected sensitive pattern: Generic - 1728. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_generic_1730',name:"Generic - 1730",severity:'issue',
     patterns:[new RegExp("gitlab_private_token", 'gi')],
     description:'Detected sensitive pattern: Generic - 1730. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_generic_1731',name:"Generic - 1731",severity:'issue',
     patterns:[new RegExp("google_cm", 'gi')],
     description:'Detected sensitive pattern: Generic - 1731. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_generic_1732',name:"Generic - 1732",severity:'issue',
     patterns:[new RegExp("google_maps_key", 'gi')],
     description:'Detected sensitive pattern: Generic - 1732. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_generic_1733',name:"Generic - 1733",severity:'issue',
     patterns:[new RegExp("heroku_api_key", 'gi')],
     description:'Detected sensitive pattern: Generic - 1733. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_generic_1734',name:"Generic - 1734",severity:'issue',
     patterns:[new RegExp("instagram_access_token", 'gi')],
     description:'Detected sensitive pattern: Generic - 1734. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_generic_1736',name:"Generic - 1736",severity:'issue',
     patterns:[new RegExp("mailgun_api_key", 'gi')],
     description:'Detected sensitive pattern: Generic - 1736. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_generic_1740',name:"Generic - 1740",severity:'issue',
     patterns:[new RegExp("paypal_key_sb", 'gi')],
     description:'Detected sensitive pattern: Generic - 1740. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_generic_1741',name:"Generic - 1741",severity:'issue',
     patterns:[new RegExp("paypal_key_live", 'gi')],
     description:'Detected sensitive pattern: Generic - 1741. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_generic_1742',name:"Generic - 1742",severity:'issue',
     patterns:[new RegExp("paypal_token_sb", 'gi')],
     description:'Detected sensitive pattern: Generic - 1742. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_generic_1743',name:"Generic - 1743",severity:'issue',
     patterns:[new RegExp("paypal_token_live", 'gi')],
     description:'Detected sensitive pattern: Generic - 1743. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_generic_1747',name:"Generic - 1747",severity:'issue',
     patterns:[new RegExp("sendgrid_api_key", 'gi')],
     description:'Detected sensitive pattern: Generic - 1747. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_generic_1748',name:"Generic - 1748",severity:'issue',
     patterns:[new RegExp("slack_api_token", 'gi')],
     description:'Detected sensitive pattern: Generic - 1748. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_generic_1749',name:"Generic - 1749",severity:'issue',
     patterns:[new RegExp("slack_webhook", 'gi')],
     description:'Detected sensitive pattern: Generic - 1749. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_generic_1753',name:"Generic - 1753",severity:'issue',
     patterns:[new RegExp("twilio_sid_token", 'gi')],
     description:'Detected sensitive pattern: Generic - 1753. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_generic_1754',name:"Generic - 1754",severity:'issue',
     patterns:[new RegExp("twitter_api_secret", 'gi')],
     description:'Detected sensitive pattern: Generic - 1754. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_generic_1755',name:"Generic - 1755",severity:'issue',
     patterns:[new RegExp("twitter_bearer_token", 'gi')],
     description:'Detected sensitive pattern: Generic - 1755. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_generic_1757',name:"Generic - 1757",severity:'issue',
     patterns:[new RegExp("stripe_key_live", 'gi')],
     description:'Detected sensitive pattern: Generic - 1757. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_generic_1765',name:"Generic - 1765",severity:'issue',
     patterns:[new RegExp("s3-[a-z0-9-]+\\.amazonaws\\.com/[a-z0-9._-]+", 'gi')],
     description:'Detected sensitive pattern: Generic - 1765. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_github',name:"GitHub",severity:'issue',
     patterns:[new RegExp("[gG][iI][tT][hH][uU][bB].*[''|\"][0-9a-zA-Z]{35,40}[''|\"]", 'gi')],
     description:'Detected sensitive pattern: GitHub. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_github_2',name:"Github - 2",severity:'issue',
     patterns:[new RegExp("\\b((?:ghp|gho|ghu|ghs|ghr)_[a-zA-Z0-9]{36,255}\\b)", 'gi')],
     description:'Detected sensitive pattern: Github - 2. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_github_access_token',name:"GitHub Access Token",severity:'issue',
     patterns:[new RegExp("([a-zA-Z0-9_-]*:[a-zA-Z0-9_-]+@github.com*)$", 'gi')],
     description:'Detected sensitive pattern: GitHub Access Token. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_github_access_token_1',name:"github_access_token - 1",severity:'issue',
     patterns:[new RegExp("github[_-]?access[_-]?token(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: github_access_token - 1. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_github_access_token_2',name:"github_access_token - 2",severity:'issue',
     patterns:[new RegExp("[a-zA-Z0-9_-]*:[a-zA-Z0-9_-]+@github.com*", 'gi')],
     description:'Detected sensitive pattern: github_access_token - 2. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_github_api_key',name:"github_api_key",severity:'issue',
     patterns:[new RegExp("github[_-]?api[_-]?key(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: github_api_key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_github_api_token',name:"github_api_token",severity:'issue',
     patterns:[new RegExp("github[_-]?api[_-]?token(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: github_api_token. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_github_app_token',name:"Github App Token",severity:'issue',
     patterns:[new RegExp("(ghu|ghs)_[0-9a-zA-Z]{36}", 'gi')],
     description:'Detected sensitive pattern: Github App Token. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_github_auth',name:"github_auth",severity:'issue',
     patterns:[new RegExp("github[_-]?auth(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: github_auth. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_github_auth_token',name:"github_auth_token",severity:'issue',
     patterns:[new RegExp("github[_-]?auth[_-]?token(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: github_auth_token. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_github_client_secret',name:"github_client_secret",severity:'issue',
     patterns:[new RegExp("github[_-]?client[_-]?secret(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: github_client_secret. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_github_deploy_hb_doc_pass',name:"github_deploy_hb_doc_pass",severity:'issue',
     patterns:[new RegExp("github[_-]?deploy[_-]?hb[_-]?doc[_-]?pass(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: github_deploy_hb_doc_pass. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_github_deployment_token',name:"github_deployment_token",severity:'issue',
     patterns:[new RegExp("github[_-]?deployment[_-]?token(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: github_deployment_token. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_github_hunter_token',name:"github_hunter_token",severity:'issue',
     patterns:[new RegExp("github[_-]?hunter[_-]?token(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: github_hunter_token. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_github_hunter_username',name:"github_hunter_username",severity:'issue',
     patterns:[new RegExp("github[_-]?hunter[_-]?username(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: github_hunter_username. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_github_key',name:"github_key",severity:'issue',
     patterns:[new RegExp("github[_-]?key(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: github_key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_github_oauth',name:"github_oauth",severity:'issue',
     patterns:[new RegExp("github[_-]?oauth(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: github_oauth. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_github_oauth_access_token',name:"Github OAuth Access Token",severity:'issue',
     patterns:[new RegExp("gho_[0-9a-zA-Z]{36}", 'gi')],
     description:'Detected sensitive pattern: Github OAuth Access Token. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_github_oauth_token',name:"github_oauth_token",severity:'issue',
     patterns:[new RegExp("github[_-]?oauth[_-]?token(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: github_oauth_token. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_github_old',name:"Github_old",severity:'issue',
     patterns:[new RegExp("(?:github)[^\\.].{0,40}[ =:'\"]+([a-f0-9]{40})\\b", 'gi')],
     description:'Detected sensitive pattern: Github_old. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_github_password',name:"github_password",severity:'issue',
     patterns:[new RegExp("github[_-]?password(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: github_password. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_github_personal_access_token',name:"Github Personal Access Token",severity:'issue',
     patterns:[new RegExp("ghp_[0-9a-zA-Z]{36}", 'gi')],
     description:'Detected sensitive pattern: Github Personal Access Token. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_github_pwd',name:"github_pwd",severity:'issue',
     patterns:[new RegExp("github[_-]?pwd(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: github_pwd. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_github_refresh_token',name:"Github Refresh Token",severity:'issue',
     patterns:[new RegExp("ghr_[0-9a-zA-Z]{76}", 'gi')],
     description:'Detected sensitive pattern: Github Refresh Token. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_github_release_token',name:"github_release_token",severity:'issue',
     patterns:[new RegExp("github[_-]?release[_-]?token(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: github_release_token. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_github_repo',name:"github_repo",severity:'issue',
     patterns:[new RegExp("github[_-]?repo(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: github_repo. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_github_token',name:"github_token",severity:'issue',
     patterns:[new RegExp("github[_-]?token(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: github_token. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_github_tokens',name:"github_tokens",severity:'issue',
     patterns:[new RegExp("github[_-]?tokens(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: github_tokens. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_githubapp_1',name:"Githubapp - 1",severity:'issue',
     patterns:[new RegExp("(?:github).{0,40}\\b([0-9]{6})\\b", 'gi')],
     description:'Detected sensitive pattern: Githubapp - 1. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_gitlab',name:"Gitlab",severity:'issue',
     patterns:[new RegExp("(?:gitlab).{0,40}\\b([a-zA-Z0-9\\-=_]{20,22})\\b", 'gi')],
     description:'Detected sensitive pattern: Gitlab. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_gitlab_user_email',name:"gitlab_user_email",severity:'issue',
     patterns:[new RegExp("gitlab[_-]?user[_-]?email(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: gitlab_user_email. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_gitlabv2',name:"Gitlabv2",severity:'issue',
     patterns:[new RegExp("\\b(glpat-[a-zA-Z0-9\\-=_]{20,22})\\b", 'gi')],
     description:'Detected sensitive pattern: Gitlabv2. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_google_account_type',name:"google_account_type",severity:'issue',
     patterns:[new RegExp("google[_-]?account[_-]?type(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: google_account_type. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_google_api_key',name:"Google API Key",severity:'issue',
     patterns:[new RegExp("AIza[0-9a-z-_]{35}", 'gi')],
     description:'Detected sensitive pattern: Google API Key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_google_calendar_uri',name:"Google Calendar URI",severity:'issue',
     patterns:[new RegExp("https://www\\.google\\.com/calendar/embed\\?src=[A-Za-z0-9%@&;=\\-_\\./]+", 'gi')],
     description:'Detected sensitive pattern: Google Calendar URI. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_google_client_email',name:"google_client_email",severity:'issue',
     patterns:[new RegExp("google[_-]?client[_-]?email(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: google_client_email. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_google_client_id',name:"google_client_id",severity:'issue',
     patterns:[new RegExp("google[_-]?client[_-]?id(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: google_client_id. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_google_client_secret',name:"google_client_secret",severity:'issue',
     patterns:[new RegExp("google[_-]?client[_-]?secret(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: google_client_secret. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_google_cloud_platform_oauth',name:"Google Cloud Platform OAuth",severity:'issue',
     patterns:[new RegExp("[0-9]+-[0-9A-Za-z_]{32}\\.apps\\.googleusercontent\\.com", 'gi')],
     description:'Detected sensitive pattern: Google Cloud Platform OAuth. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_google_gcp_service_account',name:"Google (GCP) Service Account",severity:'issue',
     patterns:[new RegExp("\"type\": \"service_account\"", 'gi')],
     description:'Detected sensitive pattern: Google (GCP) Service Account. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_google_maps_api_key',name:"google_maps_api_key",severity:'issue',
     patterns:[new RegExp("google[_-]?maps[_-]?api[_-]?key(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: google_maps_api_key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_google_oauth',name:"google_oauth",severity:'issue',
     patterns:[new RegExp("(ya29.[0-9A-Za-z-_]+)", 'gi')],
     description:'Detected sensitive pattern: google_oauth. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_google_oauth_access_token',name:"Google OAuth Access Token",severity:'issue',
     patterns:[new RegExp("ya29\\.[0-9A-Za-z\\-_]+", 'gi')],
     description:'Detected sensitive pattern: Google OAuth Access Token. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_google_patterns',name:"google_patterns",severity:'issue',
     patterns:[new RegExp("(?:google_client_id|google_client_secret|google_client_token)", 'gi')],
     description:'Detected sensitive pattern: google_patterns. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_google_private_key',name:"google_private_key",severity:'issue',
     patterns:[new RegExp("google[_-]?private[_-]?key(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: google_private_key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_google_url',name:"google_url",severity:'issue',
     patterns:[new RegExp("([0-9]{12}-[a-z0-9]{32}.apps.googleusercontent.com)", 'gi')],
     description:'Detected sensitive pattern: google_url. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_gren_github_token',name:"gren_github_token",severity:'issue',
     patterns:[new RegExp("gren[_-]?github[_-]?token(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: gren_github_token. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_heroku',name:"Heroku",severity:'issue',
     patterns:[new RegExp("(?:heroku).{0,40}\\b([0-9Aa-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\\b", 'gi')],
     description:'Detected sensitive pattern: Heroku. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_heroku_api_key',name:"Heroku API Key",severity:'issue',
     patterns:[new RegExp("[hH][eE][rR][oO][kK][uU].*[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}", 'gi')],
     description:'Detected sensitive pattern: Heroku API Key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_heroku_api_key_api_key',name:"heroku_api_key_api_key",severity:'issue',
     patterns:[new RegExp("([h|H][e|E][r|R][o|O][k|K][u|U].{0,30}[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12})", 'gi')],
     description:'Detected sensitive pattern: heroku_api_key_api_key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_heroku_email',name:"heroku_email",severity:'issue',
     patterns:[new RegExp("heroku[_-]?email(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: heroku_email. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_heroku_token',name:"heroku_token",severity:'issue',
     patterns:[new RegExp("heroku[_-]?token(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: heroku_token. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_homebrew_github_api_token',name:"homebrew_github_api_token",severity:'issue',
     patterns:[new RegExp("homebrew[_-]?github[_-]?api[_-]?token(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: homebrew_github_api_token. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_mailgun',name:"mailgun",severity:'issue',
     patterns:[new RegExp("(key-[0-9a-f]{32})", 'gi')],
     description:'Detected sensitive pattern: mailgun. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_mailgun_2',name:"Mailgun - 2",severity:'issue',
     patterns:[new RegExp("(?:mailgun).{0,40}\\b([a-zA-Z-0-9]{72})\\b", 'gi')],
     description:'Detected sensitive pattern: Mailgun - 2. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_mailgun_api_key',name:"mailgun_api_key",severity:'issue',
     patterns:[new RegExp("mailgun[_-]?api[_-]?key(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: mailgun_api_key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_mailgun_api_key_1',name:"Mailgun API Key - 1",severity:'issue',
     patterns:[new RegExp("key-[0-9a-zA-Z]{32}", 'gi')],
     description:'Detected sensitive pattern: Mailgun API Key - 1. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_mailgun_api_key_2',name:"Mailgun API key - 2",severity:'issue',
     // 'mg' alone (without the full 'mailgun' word) as a 2-char prefix matched almost
     // any 34-char alphanumeric run in binary-derived string data -- dropped it.
     patterns:[new RegExp("mailgun[0-9a-z]{32}", 'gi')],
     description:'Detected sensitive pattern: Mailgun API key - 2. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_mailgun_apikey',name:"mailgun_apikey",severity:'issue',
     patterns:[new RegExp("mailgun[_-]?apikey(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: mailgun_apikey. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_mailgun_password',name:"mailgun_password",severity:'issue',
     patterns:[new RegExp("mailgun[_-]?password(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: mailgun_password. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_mailgun_priv_key',name:"mailgun_priv_key",severity:'issue',
     patterns:[new RegExp("mailgun[_-]?priv[_-]?key(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: mailgun_priv_key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_mailgun_pub_apikey',name:"mailgun_pub_apikey",severity:'issue',
     patterns:[new RegExp("mailgun[_-]?pub[_-]?apikey(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: mailgun_pub_apikey. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_mailgun_pub_key',name:"mailgun_pub_key",severity:'issue',
     patterns:[new RegExp("mailgun[_-]?pub[_-]?key(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: mailgun_pub_key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_mailgun_secret_api_key',name:"mailgun_secret_api_key",severity:'issue',
     patterns:[new RegExp("mailgun[_-]?secret[_-]?api[_-]?key(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: mailgun_secret_api_key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_mapbox_aws_access_key_id',name:"mapbox_aws_access_key_id",severity:'issue',
     patterns:[new RegExp("mapbox[_-]?aws[_-]?access[_-]?key[_-]?id(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: mapbox_aws_access_key_id. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_mapbox_aws_secret_access_key',name:"mapbox_aws_secret_access_key",severity:'issue',
     patterns:[new RegExp("mapbox[_-]?aws[_-]?secret[_-]?access[_-]?key(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: mapbox_aws_secret_access_key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_node_pre_gyp_github_token',name:"node_pre_gyp_github_token",severity:'issue',
     patterns:[new RegExp("node[_-]?pre[_-]?gyp[_-]?github[_-]?token(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: node_pre_gyp_github_token. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_okta_client_token',name:"okta_client_token",severity:'issue',
     patterns:[new RegExp("okta[_-]?client[_-]?token(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: okta_client_token. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_okta_oauth2_client_secret',name:"okta_oauth2_client_secret",severity:'issue',
     patterns:[new RegExp("okta[_-]?oauth2[_-]?client[_-]?secret(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: okta_oauth2_client_secret. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_okta_oauth2_clientsecret',name:"okta_oauth2_clientsecret",severity:'issue',
     patterns:[new RegExp("okta[_-]?oauth2[_-]?clientsecret(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: okta_oauth2_clientsecret. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_paypal_braintree_access_token',name:"PayPal Braintree access token",severity:'issue',
     patterns:[new RegExp("access_token\\$production\\$[0-9a-z]{16}\\$[0-9a-f]{32}", 'gi')],
     description:'Detected sensitive pattern: PayPal Braintree access token. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_paypal_client_secret',name:"paypal_client_secret",severity:'issue',
     patterns:[new RegExp("paypal[_-]?client[_-]?secret(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: paypal_client_secret. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_paypaloauth_1',name:"Paypaloauth - 1",severity:'issue',
     patterns:[new RegExp("\\b([A-Za-z0-9_\\.]{7}-[A-Za-z0-9_\\.]{72})\\b", 'gi')],
     description:'Detected sensitive pattern: Paypaloauth - 1. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_paypaloauth_2',name:"Paypaloauth - 2",severity:'issue',
     patterns:[new RegExp("\\b([A-Za-z0-9_\\.]{69}-[A-Za-z0-9_\\.]{10})\\b", 'gi')],
     description:'Detected sensitive pattern: Paypaloauth - 2. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_s3_external_3_amazonaws_com',name:"s3_external_3_amazonaws_com",severity:'issue',
     patterns:[new RegExp("s3[_-]?external[_-]?3[_-]?amazonaws[_-]?com(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: s3_external_3_amazonaws_com. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_sandbox_aws_access_key_id',name:"sandbox_aws_access_key_id",severity:'issue',
     patterns:[new RegExp("sandbox[_-]?aws[_-]?access[_-]?key[_-]?id(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: sandbox_aws_access_key_id. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_sandbox_aws_secret_access_key',name:"sandbox_aws_secret_access_key",severity:'issue',
     patterns:[new RegExp("sandbox[_-]?aws[_-]?secret[_-]?access[_-]?key(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: sandbox_aws_secret_access_key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_sendgrid',name:"Sendgrid",severity:'issue',
     patterns:[new RegExp("(?:sendgrid).{0,40}(SG\\.[\\w\\-_]{20,24}\\.[\\w\\-_]{39,50})\\b", 'gi')],
     description:'Detected sensitive pattern: Sendgrid. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_sendgrid_2',name:"sendgrid - 2",severity:'issue',
     patterns:[new RegExp("sendgrid(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: sendgrid - 2. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_sendgrid_api_key',name:"SendGrid API Key",severity:'issue',
     patterns:[new RegExp("SG\\.[\\w_]{16,32}\\.[\\w_]{16,64}", 'gi')],
     description:'Detected sensitive pattern: SendGrid API Key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_sendgrid_api_key_1',name:"sendgrid_api_key - 1",severity:'issue',
     patterns:[new RegExp("sendgrid[_-]?api[_-]?key(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: sendgrid_api_key - 1. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'},
    {id:'apx_sendgrid_key',name:"sendgrid_key",severity:'issue',
     patterns:[new RegExp("sendgrid[_-]?key(=| =|:| :)", 'gi')],
     description:'Detected sensitive pattern: sendgrid_key. Ensure no secrets are hardcoded.',cwe:'CWE-798',owasp:'M9',masvs:'STORAGE-14'}
];

function findAll(node, tag) {
    if (!node) return [];
    const o = [];
    if (node.tag === tag) o.push(node);
    (node.children || []).forEach(c => o.push(...findAll(c, tag)));
    return o;
}
function findFirst(node, tag) {
    if (!node) return null;
    if (node.tag === tag) return node;
    for (const c of (node.children || [])) { const f = findFirst(c, tag); if (f) return f; }
    return null;
}
function xmlToStr(node, depth = 0) {
    if (!node) return '';
    const pad = '  '.repeat(depth);
    const attrs = Object.entries(node.attribs || {}).map(([k, v]) => ` ${k}="${esc(String(v))}"`).join('');
    if (!node.children || !node.children.length) return `${pad}<${node.tag}${attrs}/>`;
    return `${pad}<${node.tag}${attrs}>\n${node.children.map(c => xmlToStr(c, depth + 1)).join('\n')}\n${pad}</${node.tag}>`;
}

const DANGEROUS_PERMS = new Set(['READ_CONTACTS','WRITE_CONTACTS','GET_ACCOUNTS','READ_CALL_LOG','WRITE_CALL_LOG','PROCESS_OUTGOING_CALLS','READ_CALENDAR','WRITE_CALENDAR','CAMERA','RECORD_AUDIO','READ_SMS','RECEIVE_SMS','SEND_SMS','READ_PHONE_STATE','READ_PHONE_NUMBERS','CALL_PHONE','ACCESS_FINE_LOCATION','ACCESS_COARSE_LOCATION','ACCESS_BACKGROUND_LOCATION','BODY_SENSORS','ACTIVITY_RECOGNITION','READ_EXTERNAL_STORAGE','WRITE_EXTERNAL_STORAGE','BLUETOOTH_CONNECT','BLUETOOTH_SCAN','BLUETOOTH_ADVERTISE','READ_MEDIA_IMAGES','READ_MEDIA_VIDEO','READ_MEDIA_AUDIO']);

function analyzeManifest(manifest) {
    if (!manifest) return [];
    const findings = [];
    const app = findFirst(manifest, 'application');
    if (!app) return findings;
    const A = app.attribs || {};
    const f = (id, name, sev, desc, cwe, owasp, masvs, match) =>
        findings.push({ ruleId: id, ruleName: name, severity: sev, description: desc, cwe, owasp, masvs, file: 'AndroidManifest.xml', line: null, match });

    if (A.debuggable === true || A.debuggable === 'true')
        f('debuggable', 'Application Debuggable', 'issue', 'android:debuggable=true permits attaching a debugger and dumping memory at runtime.', 'CWE-489', 'M9', 'CODE-5', 'android:debuggable="true"');
    if (A.allowBackup === true || A.allowBackup === 'true')
        f('allow_backup', 'ADB Backup Enabled', 'issue', 'android:allowBackup=true enables ADB backup which can extract the full app data directory.', 'CWE-312', 'M2', 'STORAGE-8', 'android:allowBackup="true"');
    if (A.usesCleartextTraffic === true || A.usesCleartextTraffic === 'true')
        f('cleartext', 'Cleartext Traffic Allowed', 'issue', 'android:usesCleartextTraffic=true allows unencrypted HTTP.', 'CWE-319', 'M3', 'NETWORK-1', 'android:usesCleartextTraffic="true"');
    if (!A.networkSecurityConfig)
        f('no_nsc', 'No Network Security Config', 'issue', 'No network_security_config.xml found. App may allow cleartext on older Android.', 'CWE-319', 'M3', 'NETWORK-1', 'networkSecurityConfig attribute missing');

    findAll(app, 'activity').forEach(act => {
        const a = act.attribs || {};
        const n = a.name || '';
        const short = n.split('.').pop();
        if ((a.exported === true || a.exported === 'true') && !a.permission)
            f('exported_activity', 'Exported Activity Without Permission', 'issue', `Activity "${n}" is exported and can be launched by any application without restrictions.`, 'CWE-926', 'M1', 'PLATFORM-1', `<activity> ${short} [exported, no permission]`);
        if (a.taskAffinity !== undefined && a.taskAffinity !== '')
            f('task_affinity', 'Non-empty taskAffinity (Task Hijacking)', 'issue', `Activity "${n}" sets a custom taskAffinity, may enable task hijacking.`, 'CWE-926', 'M1', 'PLATFORM-3', `<activity> ${short} [taskAffinity="${a.taskAffinity}"]`);
    });
    findAll(app, 'service').forEach(svc => {
        const a = svc.attribs || {};
        const n = a.name || '';
        const short = n.split('.').pop();
        if ((a.exported === true || a.exported === 'true') && !a.permission)
            f('exported_service', 'Exported Service Without Permission', 'issue', `Service "${n}" is exported and startable by any application.`, 'CWE-926', 'M1', 'PLATFORM-1', `<service> ${short} [exported, no permission]`);
    });
    findAll(app, 'receiver').forEach(rcv => {
        const a = rcv.attribs || {};
        const n = a.name || '';
        const short = n.split('.').pop();
        if ((a.exported === true || a.exported === 'true') && !a.permission)
            f('exported_receiver', 'Exported Broadcast Receiver (No Permission)', 'issue', `Receiver "${n}" is exported without permission, any app can trigger it.`, 'CWE-926', 'M1', 'PLATFORM-1', `<receiver> ${short} [exported, no permission]`);
        const hasFilter = (rcv.children || []).some(c => c.tag === 'intent-filter');
        if (hasFilter && a.exported !== false && a.exported !== 'false' && !a.permission)
            f('receiver_auto_exported', 'Broadcast Receiver Auto-Exported via Intent Filter', 'issue', `Receiver "${n}" has intent-filter without android:exported="false", implicitly exported.`, 'CWE-926', 'M1', 'PLATFORM-1', `<receiver> ${short} [intent-filter, auto-exported]`);
    });
    findAll(app, 'provider').forEach(prov => {
        const a = prov.attribs || {};
        const n = a.name || '';
        const short = n.split('.').pop();
        if (a.exported === true || a.exported === 'true') {
            const sev = 'issue';
            f('exported_provider', 'Exported Content Provider' + (a.permission ? '' : ' (No Permission)'), sev, `Provider "${n}" is exported${a.permission ? ` (requires ${a.permission})` : ', any app can query it'}.`, 'CWE-926', 'M1', 'PLATFORM-2', `<provider> ${short} [exported${a.permission ? ', perm: ' + a.permission : ', no permission'}]`);
        }
        if (a.grantUriPermissions === true || a.grantUriPermissions === 'true')
            f('grant_uri', 'Content Provider grantUriPermissions', 'issue', `Provider "${n}" grants arbitrary URI permissions.`, 'CWE-732', 'M1', 'PLATFORM-2', `<provider> ${short} [grantUriPermissions=true]`);
    });

    findAll(app, 'activity').forEach(act => {
        const a = act.attribs || {};
        const n = a.name || '';
        const short = n.split('.').pop();
        const filters = findAll(act, 'intent-filter');
        for (const filter of filters) {
            for (const d of findAll(filter, 'data')) {
                const scheme = d.attribs?.scheme;
                if (scheme && !['http','https'].includes(scheme))
                    f('deeplink_scheme', `Custom URL Scheme: ${scheme}://`, 'issue', `Activity "${n}" handles "${scheme}://" scheme. Validate deep link input.`, 'CWE-939', 'M1', 'PLATFORM-3', `<activity> ${short} [scheme="${scheme}://"]`);
            }
        }
        if (a.launchMode === 'singleTask' && a.taskAffinity)
            f('task_hijack', 'singleTask + taskAffinity (Task Hijacking)', 'issue', `Activity "${n}" uses singleTask with taskAffinity, vulnerable to StrandHogg.`, 'CWE-926', 'M1', 'PLATFORM-3', `<activity> ${short} [singleTask + taskAffinity]`);
    });

    findAll(manifest, 'permission').forEach(perm => {
        const a = perm.attribs || {};
        const n = a.name || '';
        if (a.protectionLevel === 'normal' || a.protectionLevel === '0')
            f('custom_perm_normal', 'Custom Permission with Normal Protection', 'issue', `Permission "${n}" has protectionLevel=normal, any app can request it.`, 'CWE-732', 'M1', 'PLATFORM-1', `<permission> ${n.split('.').pop()} [protectionLevel=normal]`);
    });

    const sdk = findFirst(manifest, 'uses-sdk');
    if (sdk) {
        const min = parseInt(sdk.attribs?.minSdkVersion) || 0;
        const tgt = parseInt(sdk.attribs?.targetSdkVersion) || 0;
        if (min > 0 && min < 21) f('min_sdk', `Low minSdkVersion (API ${min})`, 'issue', `minSdkVersion=${min} (Android ${sdkToVer(min)}) includes versions with known vulns. Raise to 21+.`, 'CWE-1104', 'M8', 'RESILIENCE-8', `minSdkVersion=${min} (Android ${sdkToVer(min)})`);
        if (min > 0 && min < 24) f('min_sdk_nougat', `minSdkVersion below Android 7`, 'issue', `minSdkVersion=${min} supports devices without network security config enforcement.`, 'CWE-1104', 'M8', 'RESILIENCE-8', `minSdkVersion=${min}, no NSC enforcement below API 24`);
        if (tgt > 0 && tgt < 30) f('target_sdk', `Low targetSdkVersion (API ${tgt})`, 'issue', `targetSdkVersion=${tgt} (Android ${sdkToVer(tgt)}) misses scoped storage, permission updates. Target 33+.`, 'CWE-1104', 'M8', 'RESILIENCE-8', `targetSdkVersion=${tgt} (Android ${sdkToVer(tgt)})`);
        if (tgt > 0 && tgt < 33) f('target_sdk_13', `targetSdkVersion below Android 13`, 'issue', `targetSdkVersion=${tgt} missing notification permissions, photo picker. Target 33+.`, 'CWE-1104', 'M8', 'RESILIENCE-8', `targetSdkVersion=${tgt}`);
    }

    const perms = findAll(manifest, 'uses-permission').map(p => (p.attribs?.name || '').replace('android.permission.', ''));
    const dp = perms.filter(p => DANGEROUS_PERMS.has(p));
    if (dp.length)
        f('dangerous_perms', `${dp.length} Dangerous Permission(s)`, 'issue', `Dangerous permissions: ${dp.slice(0, 8).join(', ')}${dp.length > 8 ? '...' : ''}.`, 'CWE-250', 'M8', 'PLATFORM-1', dp.join(', '));
    return findings;
}

function extractManifestInfo(R) {
    const M = R.manifest;
    R.appInfo.packageName = M.attribs?.package || '';
    R.appInfo.versionName = M.attribs?.versionName || '';
    R.appInfo.versionCode = M.attribs?.versionCode || '';
    const sdk = findFirst(M, 'uses-sdk');
    if (sdk) {
        R.minSdk = parseInt(sdk.attribs?.minSdkVersion) || null;
        R.targetSdk = parseInt(sdk.attribs?.targetSdkVersion) || null;
        R.appInfo.minSdk = R.minSdk;
        R.appInfo.targetSdk = R.targetSdk;
    }
    const allPerms = findAll(M, 'uses-permission');
    R.permissions = allPerms.map(p => (p.attribs?.name || '').replace('android.permission.', ''));
    R.dangerousPerms = R.permissions.filter(p => DANGEROUS_PERMS.has(p));

    const collectFilters = (e) => (e.children || [])
        .filter(c => c.tag === 'intent-filter')
        .map(filt => ({
            actions:    (filt.children || []).filter(c => c.tag === 'action').map(c => c.attribs?.name || ''),
            categories: (filt.children || []).filter(c => c.tag === 'category').map(c => c.attribs?.name || ''),
            data:       (filt.children || []).filter(c => c.tag === 'data').map(c => {
                const a = c.attribs || {};
                return {
                    scheme: a.scheme || '', host: a.host || '', port: a.port || '',
                    path: a.path || '', pathPrefix: a.pathPrefix || '', pathPattern: a.pathPattern || '',
                    mimeType: a.mimeType || ''
                };
            }),
        }));

    const truthy = v => v === 'true' || v === true;

    const app = findFirst(M, 'application');
    if (app) {
        R.appInfo.appLabel              = app.attribs?.label || '';
        R.appInfo.allowBackup           = truthy(app.attribs?.allowBackup);
        R.appInfo.debuggable            = truthy(app.attribs?.debuggable);
        R.appInfo.networkSecurityConfig = app.attribs?.networkSecurityConfig || '';

        const mkComp = (tag, type) => findAll(app, tag).map(e => {
            const filters = collectFilters(e);
            const exportedAttr = e.attribs?.exported;
            const exported = truthy(exportedAttr) || (exportedAttr === undefined && filters.length > 0);
            return {
                type, name: e.attribs?.name || '', exported,
                permission: e.attribs?.permission || '',
                readPermission: e.attribs?.readPermission || '',
                writePermission: e.attribs?.writePermission || '',
                launchMode: e.attribs?.launchMode || '',
                taskAffinity: e.attribs?.taskAffinity || '',
                intentFilters: filters,
            };
        });
        const activities = mkComp('activity', 'activity').concat(mkComp('activity-alias', 'activity'));
        for (const a of activities) {
            const isMain = (a.intentFilters || []).some(f =>
                (f.actions || []).indexOf('android.intent.action.MAIN') >= 0 &&
                (f.categories || []).indexOf('android.intent.category.LAUNCHER') >= 0);
            if (isMain) { R.appInfo.mainActivity = a.name; break; }
        }
        R.components = {
            activities,
            services:  mkComp('service',  'service'),
            receivers: mkComp('receiver', 'receiver'),
            providers: findAll(app, 'provider').map(e => {
                const exportedAttr = e.attribs?.exported;
                const filters = collectFilters(e);
                const exported = truthy(exportedAttr) || (exportedAttr === undefined && filters.length > 0);
                return {
                    type: 'provider', name: e.attribs?.name || '', exported,
                    permission: e.attribs?.permission || '',
                    readPermission: e.attribs?.readPermission || '',
                    writePermission: e.attribs?.writePermission || '',
                    authorities: e.attribs?.authorities || '',
                    grantUriPermissions: truthy(e.attribs?.grantUriPermissions),
                    intentFilters: filters,
                };
            }),
        };
    }
}

// Sanity backstop for the bulk-imported 'apx_*' secret-pattern rules (~180 loose
// keyword/format regexes). Large real APKs contain a lot of binary-derived text
// (compressed assets, native blobs) that coincidentally satisfies a short
// fixed-prefix + alnum-run pattern. Real secrets are high-entropy; coincidental
// matches on binary noise tend to have repeated characters or low character
// diversity. This doesn't validate a secret is real -- it only filters out the
// most obviously-not-random matches, which measurably cut false positives on a
// real banking-app APK (e.g. "ASIAAAAAUMOUw0OhIZQg") without touching well-formed
// keys we could verify independently (e.g. a real "AIzaSy..." Google API key).
function looksLikeRealSecret(s) {
    if (!s || s.length < 10) return true; // too short to judge meaningfully either way
    if (/(.)\1{3,}/.test(s)) return false; // 4+ identical chars in a row
    const uniq = new Set(s.toLowerCase()).size;
    if (s.length >= 12 && uniq / s.length < 0.35) return false; // too repetitive for random data
    return true;
}

function analyzeContent(content, filePath, rules) {
    const findings = [];
    const safe = content.length > 300000 ? content.slice(0, 300000) : content;
    for (const rule of rules) {
        for (const pat of rule.patterns) {
            try {
                pat.lastIndex = 0;
                let m, count = 0;
                while ((m = pat.exec(safe)) !== null && count++ < 20) {
                    if (rule.id.startsWith('apx_') && !looksLikeRealSecret(m[0])) {
                        if (m.index === pat.lastIndex) pat.lastIndex++;
                        continue;
                    }
                    const ln = (safe.substring(0, m.index).match(/\n/g) || []).length + 1;
                    findings.push({
                        ruleId: rule.id, ruleName: rule.name, severity: rule.severity,
                        description: rule.description, cwe: rule.cwe, owasp: rule.owasp, masvs: rule.masvs,
                        file: filePath, line: ln, match: m[0].slice(0, 120)
                    });
                    if (m.index === pat.lastIndex) pat.lastIndex++;
                }
            } catch(e) {}
        }
    }
    return findings;
}

const TRACKER_SIGS = [
    ['Firebase', ['com/google/firebase', 'FirebaseApp', 'firebase.google.com']],
    ['Google Analytics', ['com/google/android/gms/analytics', 'GoogleAnalytics']],
    ['Google Ads (AdMob)', ['com/google/android/gms/ads', 'MobileAds', 'AdRequest']],
    ['Facebook SDK', ['com/facebook/analytics', 'FacebookSdk', 'AppEventsLogger']],
    ['Facebook Ads', ['com/facebook/ads', 'AudienceNetworkAds']],
    ['Crashlytics', ['com/google/firebase/crashlytics', 'io/fabric/sdk', 'Crashlytics.init']],
    ['Sentry', ['io/sentry', 'SentryClient', 'sentry.io']],
    ['Mixpanel', ['com/mixpanel/android', 'MixpanelAPI']],
    ['Amplitude', ['com/amplitude/android', 'Amplitude.getInstance']],
    ['AppsFlyer', ['com/appsflyer', 'AppsFlyerLib']],
    ['Adjust', ['com/adjust/sdk', 'AdjustConfig']],
    ['Branch.io', ['io/branch/referral', 'Branch.getInstance']],
    ['Braze', ['com/braze', 'com/appboy']],
    ['OneSignal', ['com/onesignal', 'OneSignal.init']],
    ['Intercom', ['io/intercom/android']],
    ['Zendesk', ['zendesk/android', 'zendesk.support']],
    ['New Relic', ['com/newrelic/agent']],
    ['Datadog', ['com/datadog/android']],
    ['Segment', ['com/segment/analytics', 'Analytics.with']],
    ['Stripe', ['com/stripe/android', 'Stripe(']],
    ['PayPal', ['com/paypal/android', 'PayPalService']],
    ['Braintree', ['com/braintreepayments']],
    ['Leanplum', ['com/leanplum']],
    ['MoPub', ['com/mopub/mobileads']],
    ['IronSource', ['com/ironsource']],
    ['AppLovin', ['com/applovin']],
    ['Unity Ads', ['com/unity3d/ads']],
    ['Vungle', ['com/vungle']],
    ['Chartboost', ['com/chartboost/sdk']],
    ['Flurry', ['com/flurry/android']],
    ['CleverTap', ['com/clevertap/android']],
    ['OkHttp', ['okhttp3', 'OkHttpClient']],
    ['Retrofit', ['retrofit2', 'Retrofit.Builder']],
    ['Glide', ['com/bumptech/glide']],
    ['Picasso', ['com/squareup/picasso']],
    ['Room Database', ['androidx/room', 'RoomDatabase']],
    ['Kotlin Coroutines', ['kotlinx/coroutines']],
    ['RxJava', ['io/reactivex', 'rx/Observable']],
    ['Dagger/Hilt', ['dagger/hilt', 'com/google/dagger']],
];
function detectTrackers(strings, files) {
    const combined = strings.slice(0, 30000).join('\n') + '\n' + files.join('\n');
    return [...new Set(TRACKER_SIGS.filter(([, sigs]) => sigs.some(s => combined.includes(s))).map(([name]) => name))];
}

// The Jetpack Navigation library's own deep-link Intent-extra key constants.
// Present verbatim in the dex string pool whenever an app uses
// NavController.handleDeepLink() with implicit/explicit deep links — R8/ProGuard
// minification renames identifiers but does not alter string literal content, so
// this survives in release builds. Checked against the FULL string pool (not the
// per-class decompiled-source scan, which is capped at 1000 classes/dex for
// performance and can miss this since it lives in a third-party library class).
const NAV_DEEPLINK_MARKERS = [
    'android-support-nav:controller:deepLinkIds',
    'android-support-nav:controller:deepLinkArgs',
    'android-support-nav:controller:deepLinkExtras',
];
function detectNavDeepLinkHandling(strings) {
    return strings.some(s => NAV_DEEPLINK_MARKERS.some(m => s.includes(m)));
}

function buildSmaliTree(classes, tree, dexIdx) {
    const limited = classes.slice(0, 5000);
    for (const cls of limited) {
        const raw = cls.name.replace(/^L/, '').replace(/;$/, '');
        const name = raw.replace(/\//g, '.');
        const parts = name.split('.');
        let cur = tree;
        for (let i = 0; i < parts.length - 1; i++) {
            const p = parts[i];
            if (!cur[p]) cur[p] = { _type: 'pkg', _ch: {} };
            cur = cur[p]._ch;
        }
        cur[parts[parts.length - 1]] = { _type: 'class', _cls: cls, _fqn: name, _dexIdx: dexIdx || 0 };
    }
}

function dexTypeToJava(t) {
    if (!t) return 'Object';
    const PRIM = { 'V':'void','Z':'boolean','B':'byte','S':'short','C':'char','I':'int','J':'long','F':'float','D':'double' };
    if (PRIM[t]) return PRIM[t];
    if (t.startsWith('[')) return dexTypeToJava(t.slice(1)) + '[]';
    if (t.startsWith('L')) {
        const inner = t.slice(1, t.endsWith(';') ? -1 : undefined);
        return inner.split('/').pop() || inner;
    }
    return t;
}

function generateJavaView(cls, buf, allStrings, allTypes, allMethods, allFields) {
    const ACC = [
        [0x0001,'public'],[0x0002,'private'],[0x0004,'protected'],
        [0x0008,'static'],[0x0010,'final'],[0x0400,'abstract'],
        [0x1000,'synthetic']
    ];
    const mods = f => ACC.filter(([bit]) => f & bit).map(([,n]) => n).join(' ');

    const isIface = (cls.flags & 0x0200) !== 0;
    const isEnum  = (cls.flags & 0x4000) !== 0;
    const isAbst  = (cls.flags & 0x0400) !== 0;

    const fqn = (cls.name || '').replace(/^L/, '').replace(/;$/, '').replace(/\//g, '.');
    const dot = fqn.lastIndexOf('.');
    const pkg = dot > 0 ? fqn.slice(0, dot) : '';
    const simpleName = dot > 0 ? fqn.slice(dot + 1) : fqn;
    const superSimple = dexTypeToJava(cls.superName);

    let out = '// decompiled output - not compilable\n';
    if (pkg) out += `package ${pkg};\n\n`;
    if (cls.srcFile) out += `// Source: ${cls.srcFile}\n`;

    const accessMods = mods(cls.flags & ~0x0200 & ~0x4000 & ~0x0400);
    const kwExtra = isAbst && !isIface ? 'abstract ' : '';
    const kw = isEnum ? 'enum' : isIface ? 'interface' : 'class';
    out += `${accessMods}${accessMods ? ' ' : ''}${kwExtra}${kw} ${simpleName}`;
    if (!isIface && !isEnum && superSimple && superSimple !== 'Object') {
        out += ` extends ${superSimple}`;
    }
    const ifaces = (cls.interfaces || []).map(t => dexTypeToJava(t)).filter(Boolean);
    if (ifaces.length) {
        out += ` ${isIface ? 'extends' : 'implements'} ${ifaces.join(', ')}`;
    }
    out += ' {\n';

    const staticFields   = (cls.fields || []).filter(f => f.isStatic).slice(0, 60);
    const instanceFields = (cls.fields || []).filter(f => !f.isStatic).slice(0, 60);
    if (staticFields.length) {
        out += '\n    // -- Static fields\n';
        for (const f of staticFields)
            out += `    ${mods(f.flags)} ${dexTypeToJava(f.type)} ${f.name};\n`;
    }
    if (instanceFields.length) {
        out += '\n    // -- Instance fields\n';
        for (const f of instanceFields)
            out += `    ${mods(f.flags)} ${dexTypeToJava(f.type)} ${f.name};\n`;
    }

    const methodList = (cls.methods || []).slice(0, 120);
    const directMethods  = methodList.filter(m => m.isDirect);
    const virtualMethods = methodList.filter(m => !m.isDirect);

    const hasBuf = buf && (buf instanceof ArrayBuffer ? buf.byteLength > 0 : buf.buffer?.byteLength > 0);
    const dexBuf = hasBuf ? buf : null;
    const dexV = dexBuf ? new DataView(dexBuf instanceof ArrayBuffer ? dexBuf : dexBuf.buffer) : null;

    const renderMethod = (m) => {
        const ret    = dexTypeToJava(m.returnType || 'V');
        const params = (m.paramTypes || []).map((t, i) => `${dexTypeToJava(t)} arg${i}`).join(', ');
        const mmods  = mods(m.af || 0);
        const isCtor = m.name === '<init>' || m.name === '<clinit>';
        const isStaticMethod = (m.af & 0x0008) !== 0;
        const retStr = isCtor ? '' : ret + ' ';
        const nameStr = isCtor ? simpleName : (m.name || '?');
        out += `\n    ${mmods}${mmods ? ' ' : ''}${retStr}${nameStr}(${params}) {\n`;

        if (m.co && dexBuf) {
            const declaredParams = (m.paramTypes || []).length;
            const totalParams = isStaticMethod ? declaredParams : declaredParams + 1;
            let regCount = 0;
            try { regCount = dexV.getUint16(m.co, true); } catch(e) { regCount = totalParams; }
            out += decompileToJava(dexBuf, m.co, allStrings || [], allTypes || [], allMethods || [], allFields || [], regCount, totalParams, isStaticMethod);
        } else {
            out += `        // abstract / native\n`;
        }
        out += '    }\n';
    };

    if (directMethods.length) {
        out += '\n    // -- Constructors / static methods\n';
        directMethods.forEach(renderMethod);
    }
    if (virtualMethods.length) {
        out += '\n    // -- Virtual methods\n';
        virtualMethods.forEach(renderMethod);
    }

    out += '\n}\n';
    return out;
}

function smaliFlags(f) {
    const p = [];
    if (f & 0x0001) p.push('public');
    if (f & 0x0002) p.push('private');
    if (f & 0x0004) p.push('protected');
    if (f & 0x0008) p.push('static');
    if (f & 0x0010) p.push('final');
    if (f & 0x0040) p.push('bridge');
    if (f & 0x0080) p.push('varargs');
    if (f & 0x0100) p.push('native');
    if (f & 0x0200) p.push('interface');
    if (f & 0x0400) p.push('abstract');
    if (f & 0x1000) p.push('synthetic');
    if (f & 0x4000) p.push('enum');
    if (f & 0x10000) p.push('constructor');
    return p.join(' ');
}

function disassembleCode(buf, co, strings, types, methods, fields) {
    try {
        if (!co || !buf) return '    # abstract / native';
        const ab = buf instanceof ArrayBuffer ? buf : buf.buffer;
        const v = new DataView(ab);
        const b = new Uint8Array(ab);
        if (co + 16 > b.length) return '    # invalid code_off';
        const u16 = o => v.getUint16(o, true);
        const i16 = o => v.getInt16(o, true);
        const u32 = o => v.getUint32(o, true);
        const regs = u16(co);
        const insn_count = Math.min(u32(co + 12), 2000);
        const base = co + 16;
        if (base + insn_count * 2 > b.length) return `    .registers ${regs}\n    # truncated`;
        const iw = i => u16(base + i * 2);
        const sw = i => i16(base + i * 2);
        const mref = i => {
            if (i >= methods.length) return `method@${i}`;
            const m = methods[i];
            return `${m.cls}->${m.name}(${(m.paramTypes||[]).join('')})${m.returnType||'V'}`;
        };
        const fref = i => {
            if (i >= fields.length) return `field@${i}`;
            const f = fields[i];
            return `${f.cls}->${f.name}:${f.type}`;
        };
        const tref = i => i < types.length ? types[i] : `type@${i}`;
        const sref = i => {
            if (i >= strings.length) return `string@${i}`;
            return `"${strings[i].replace(/\\/g,'\\\\').replace(/"/g,'\\"').replace(/\n/g,'\\n').replace(/\r/g,'\\r').slice(0,120)}"`;
        };
        const lbl = t => `:L${(t<0?'m':'')+(Math.abs(t)).toString(16).padStart(4,'0')}`;

        const branchTargetPCs = new Set();
        { let _pc = 0, _itr = 0;
          while (_pc < insn_count && _itr++ < 6000) {
            const _w0 = iw(_pc); const _op = _w0 & 0xFF;
            const _A = (_w0 >> 8) & 0xFF;
            let _sz = 1;
            if (_op >= 0x02 && _op <= 0x03) _sz = _op === 0x02 ? 2 : 3;
            else if (_op >= 0x05 && _op <= 0x06) _sz = _op === 0x05 ? 2 : 3;
            else if (_op >= 0x08 && _op <= 0x09) _sz = _op === 0x08 ? 2 : 3;
            else if (_op >= 0x13 && _op <= 0x15) _sz = 2;
            else if (_op === 0x14) _sz = 3;
            else if (_op >= 0x16 && _op <= 0x17) _sz = _op === 0x16 ? 2 : 3;
            else if (_op === 0x18) _sz = 5;
            else if (_op === 0x19) _sz = 2;
            else if (_op === 0x1a) _sz = 2;
            else if (_op === 0x1b) _sz = 3;
            else if (_op === 0x1c) _sz = 2;
            else if (_op === 0x1f || _op === 0x20) _sz = 2;
            else if (_op === 0x22 || _op === 0x23) _sz = 2;
            else if (_op === 0x24 || _op === 0x25) _sz = 3;
            else if (_op === 0x26) _sz = 3;
            else if (_op === 0x28) { const o8 = (_A >= 128 ? _A - 256 : _A); branchTargetPCs.add(_pc + o8); }
            else if (_op === 0x29) { _sz = 2; branchTargetPCs.add(_pc + sw(_pc+1)); }
            else if (_op === 0x2a) { _sz = 3; branchTargetPCs.add(_pc + ((iw(_pc+2)<<16)|iw(_pc+1))); }
            else if (_op === 0x2b || _op === 0x2c) _sz = 2;
            else if (_op >= 0x2d && _op <= 0x31) _sz = 2;
            else if (_op >= 0x32 && _op <= 0x37) { _sz = 2; branchTargetPCs.add(_pc + sw(_pc+1)); }
            else if (_op >= 0x38 && _op <= 0x3d) { _sz = 2; branchTargetPCs.add(_pc + sw(_pc+1)); }
            else if ((_op >= 0x44 && _op <= 0x51) || (_op >= 0x52 && _op <= 0x6d)) _sz = 2;
            else if ((_op >= 0x6e && _op <= 0x72) || (_op >= 0x74 && _op <= 0x78)) _sz = 3;
            else if (_op >= 0x90 && _op <= 0xaf) _sz = 2;
            else if (_op >= 0xd0 && _op <= 0xe2) _sz = 2;
            _pc += _sz;
          }
        }

        const tries_size = u16(co + 6);
        const tryInfo = [];
        if (tries_size > 0) {
            let triesOff = base + insn_count * 2;
            if (triesOff % 4 !== 0) triesOff += 2;
            for (let t = 0; t < Math.min(tries_size, 20); t++) {
                const off = triesOff + t * 8;
                if (off + 8 <= b.length) {
                    const startAddr = u32(off);
                    const insnCount = u16(off + 4);
                    const handlerOff = u16(off + 6);
                    tryInfo.push({ start: startAddr, count: insnCount, handler: handlerOff });
                }
            }
        }

        const out = [`    .registers ${regs}`];
        for (const t of tryInfo) {
            out.push(`    .catch all {:L${t.start.toString(16).padStart(4,'0')} .. :L${(t.start+t.count).toString(16).padStart(4,'0')}} :handler_${t.handler.toString(16)}`);
        }
        out.push('');

        let pc = 0, itr = 0;
        while (pc < insn_count && itr++ < 6000) {
            if (branchTargetPCs.has(pc)) {
                out.push(`\n    ${lbl(pc)}`);
            }
            const w0 = iw(pc);
            const op = w0 & 0xFF;
            const A = (w0 >> 8) & 0xFF;
            const a = (w0 >> 8) & 0xF;
            const bN = (w0 >> 12) & 0xF;
            let s = '', sz = 1;
            switch (op) {
                case 0x00: s='nop'; break;
                case 0x01: s=`move v${a}, v${bN}`; break;
                case 0x02: sz=2; s=`move/from16 v${A}, v${iw(pc+1)}`; break;
                case 0x03: sz=3; s=`move/16 v${iw(pc+1)}, v${iw(pc+2)}`; break;
                case 0x04: s=`move-wide v${a}, v${bN}`; break;
                case 0x05: sz=2; s=`move-wide/from16 v${A}, v${iw(pc+1)}`; break;
                case 0x06: sz=3; s=`move-wide/16 v${iw(pc+1)}, v${iw(pc+2)}`; break;
                case 0x07: s=`move-object v${a}, v${bN}`; break;
                case 0x08: sz=2; s=`move-object/from16 v${A}, v${iw(pc+1)}`; break;
                case 0x09: sz=3; s=`move-object/16 v${iw(pc+1)}, v${iw(pc+2)}`; break;
                case 0x0a: s=`move-result v${A}`; break;
                case 0x0b: s=`move-result-wide v${A}`; break;
                case 0x0c: s=`move-result-object v${A}`; break;
                case 0x0d: s=`move-exception v${A}`; break;
                case 0x0e: s='return-void'; break;
                case 0x0f: s=`return v${A}`; break;
                case 0x10: s=`return-wide v${A}`; break;
                case 0x11: s=`return-object v${A}`; break;
                case 0x12: { const lit=(bN&8)?bN-16:bN; s=`const/4 v${a}, #${lit}`; break; }
                case 0x13: sz=2; s=`const/16 v${A}, #${sw(pc+1)}`; break;
                case 0x14: sz=3; s=`const v${A}, #${(iw(pc+2)<<16)|iw(pc+1)}`; break;
                case 0x15: sz=2; s=`const/high16 v${A}, #0x${iw(pc+1).toString(16)}0000`; break;
                case 0x16: sz=2; s=`const-wide/16 v${A}, #${sw(pc+1)}`; break;
                case 0x17: sz=3; s=`const-wide/32 v${A}, #${(iw(pc+2)<<16)|iw(pc+1)}`; break;
                case 0x18: sz=5; s=`const-wide v${A}, #wide`; break;
                case 0x19: sz=2; s=`const-wide/high16 v${A}, #0x${iw(pc+1).toString(16)}000000000000`; break;
                case 0x1a: sz=2; s=`const-string v${A}, ${sref(iw(pc+1))}`; break;
                case 0x1b: sz=3; s=`const-string/jumbo v${A}, ${sref((iw(pc+2)<<16)|iw(pc+1))}`; break;
                case 0x1c: sz=2; s=`const-class v${A}, ${tref(iw(pc+1))}`; break;
                case 0x1d: s=`monitor-enter v${A}`; break;
                case 0x1e: s=`monitor-exit v${A}`; break;
                case 0x1f: sz=2; s=`check-cast v${A}, ${tref(iw(pc+1))}`; break;
                case 0x20: sz=2; s=`instance-of v${a}, v${bN}, ${tref(iw(pc+1))}`; break;
                case 0x21: s=`array-length v${a}, v${bN}`; break;
                case 0x22: sz=2; s=`new-instance v${A}, ${tref(iw(pc+1))}`; break;
                case 0x23: sz=2; s=`new-array v${a}, v${bN}, ${tref(iw(pc+1))}`; break;
                case 0x24: { sz=3; const cnt=(w0>>12)&0xF; s=`filled-new-array {${cnt > 0 ? '...' : ''}}, ${tref(iw(pc+1))}`; break; }
                case 0x25: sz=3; s=`filled-new-array/range {v${iw(pc+2)} .. v${iw(pc+2)+A-1}}, ${tref(iw(pc+1))}`; break;
                case 0x26: { sz=3; const off=(iw(pc+2)<<16)|iw(pc+1); s=`fill-array-data v${A}, ${lbl(pc+off)}`; break; }
                case 0x27: s=`throw v${A}`; break;
                case 0x28: { const o8=(A>=128?A-256:A); s=`goto ${lbl(pc+o8)}`; break; }
                case 0x29: { sz=2; s=`goto/16 ${lbl(pc+sw(pc+1))}`; break; }
                case 0x2a: { sz=3; const o=(iw(pc+2)<<16)|iw(pc+1); s=`goto/32 ${lbl(pc+o)}`; break; }
                case 0x2b: { sz=2; s=`packed-switch v${A}, ${lbl(pc+sw(pc+1))}`; break; }
                case 0x2c: { sz=2; s=`sparse-switch v${A}, ${lbl(pc+sw(pc+1))}`; break; }
                case 0x2d: { sz=2; const w1=iw(pc+1); s=`cmpl-float v${A}, v${w1&0xFF}, v${(w1>>8)&0xFF}`; break; }
                case 0x2e: { sz=2; const w1=iw(pc+1); s=`cmpg-float v${A}, v${w1&0xFF}, v${(w1>>8)&0xFF}`; break; }
                case 0x2f: { sz=2; const w1=iw(pc+1); s=`cmpl-double v${A}, v${w1&0xFF}, v${(w1>>8)&0xFF}`; break; }
                case 0x30: { sz=2; const w1=iw(pc+1); s=`cmpg-double v${A}, v${w1&0xFF}, v${(w1>>8)&0xFF}`; break; }
                case 0x31: { sz=2; const w1=iw(pc+1); s=`cmp-long v${A}, v${w1&0xFF}, v${(w1>>8)&0xFF}`; break; }
                case 0x32: { sz=2; s=`if-eq v${a}, v${bN}, ${lbl(pc+sw(pc+1))}`; break; }
                case 0x33: { sz=2; s=`if-ne v${a}, v${bN}, ${lbl(pc+sw(pc+1))}`; break; }
                case 0x34: { sz=2; s=`if-lt v${a}, v${bN}, ${lbl(pc+sw(pc+1))}`; break; }
                case 0x35: { sz=2; s=`if-ge v${a}, v${bN}, ${lbl(pc+sw(pc+1))}`; break; }
                case 0x36: { sz=2; s=`if-gt v${a}, v${bN}, ${lbl(pc+sw(pc+1))}`; break; }
                case 0x37: { sz=2; s=`if-le v${a}, v${bN}, ${lbl(pc+sw(pc+1))}`; break; }
                case 0x38: { sz=2; s=`if-eqz v${A}, ${lbl(pc+sw(pc+1))}`; break; }
                case 0x39: { sz=2; s=`if-nez v${A}, ${lbl(pc+sw(pc+1))}`; break; }
                case 0x3a: { sz=2; s=`if-ltz v${A}, ${lbl(pc+sw(pc+1))}`; break; }
                case 0x3b: { sz=2; s=`if-gez v${A}, ${lbl(pc+sw(pc+1))}`; break; }
                case 0x3c: { sz=2; s=`if-gtz v${A}, ${lbl(pc+sw(pc+1))}`; break; }
                case 0x3d: { sz=2; s=`if-lez v${A}, ${lbl(pc+sw(pc+1))}`; break; }
                case 0x44: case 0x45: case 0x46: case 0x47: case 0x48: case 0x49: case 0x4a: {
                    const NS=['aget','aget-wide','aget-object','aget-boolean','aget-byte','aget-char','aget-short'];
                    sz=2; const w1=iw(pc+1); s=`${NS[op-0x44]} v${A}, v${w1&0xFF}, v${(w1>>8)&0xFF}`; break;
                }
                case 0x4b: case 0x4c: case 0x4d: case 0x4e: case 0x4f: case 0x50: case 0x51: {
                    const NS=['aput','aput-wide','aput-object','aput-boolean','aput-byte','aput-char','aput-short'];
                    sz=2; const w1=iw(pc+1); s=`${NS[op-0x4b]} v${A}, v${w1&0xFF}, v${(w1>>8)&0xFF}`; break;
                }
                case 0x52: case 0x53: case 0x54: case 0x55: case 0x56: case 0x57: case 0x58: {
                    const NS=['iget','iget-wide','iget-object','iget-boolean','iget-byte','iget-char','iget-short'];
                    sz=2; s=`${NS[op-0x52]} v${a}, v${bN}, ${fref(iw(pc+1))}`; break;
                }
                case 0x59: case 0x5a: case 0x5b: case 0x5c: case 0x5d: case 0x5e: case 0x5f: {
                    const NS=['iput','iput-wide','iput-object','iput-boolean','iput-byte','iput-char','iput-short'];
                    sz=2; s=`${NS[op-0x59]} v${a}, v${bN}, ${fref(iw(pc+1))}`; break;
                }
                case 0x60: case 0x61: case 0x62: case 0x63: case 0x64: case 0x65: case 0x66: {
                    const NS=['sget','sget-wide','sget-object','sget-boolean','sget-byte','sget-char','sget-short'];
                    sz=2; s=`${NS[op-0x60]} v${A}, ${fref(iw(pc+1))}`; break;
                }
                case 0x67: case 0x68: case 0x69: case 0x6a: case 0x6b: case 0x6c: case 0x6d: {
                    const NS=['sput','sput-wide','sput-object','sput-boolean','sput-byte','sput-char','sput-short'];
                    sz=2; s=`${NS[op-0x67]} v${A}, ${fref(iw(pc+1))}`; break;
                }
                case 0x6e: case 0x6f: case 0x70: case 0x71: case 0x72: {
                    const NS=['invoke-virtual','invoke-super','invoke-direct','invoke-static','invoke-interface'];
                    sz=3; const w1=iw(pc+1), w2=iw(pc+2);
                    const cnt=(w0>>12)&0xF, ref=w1;
                    const regsArr=[w2&0xF,(w2>>4)&0xF,(w2>>8)&0xF,(w2>>12)&0xF,(w0>>8)&0xF].slice(0,cnt).map(r=>`v${r}`).join(', ');
                    s=`${NS[op-0x6e]} {${regsArr}}, ${mref(ref)}`; break;
                }
                case 0x74: case 0x75: case 0x76: case 0x77: case 0x78: {
                    const NS=['invoke-virtual/range','invoke-super/range','invoke-direct/range','invoke-static/range','invoke-interface/range'];
                    sz=3; const w1=iw(pc+1), w2=iw(pc+2);
                    s=`${NS[op-0x74]} {v${w2} .. v${w2+A-1}}, ${mref(w1)}`; break;
                }
                case 0x7b: s=`neg-int v${a}, v${bN}`; break;
                case 0x7c: s=`not-int v${a}, v${bN}`; break;
                case 0x7d: s=`neg-long v${a}, v${bN}`; break;
                case 0x7e: s=`not-long v${a}, v${bN}`; break;
                case 0x7f: s=`neg-float v${a}, v${bN}`; break;
                case 0x80: s=`neg-double v${a}, v${bN}`; break;
                case 0x81: s=`int-to-long v${a}, v${bN}`; break;
                case 0x82: s=`int-to-float v${a}, v${bN}`; break;
                case 0x83: s=`int-to-double v${a}, v${bN}`; break;
                case 0x84: s=`long-to-int v${a}, v${bN}`; break;
                case 0x85: s=`long-to-float v${a}, v${bN}`; break;
                case 0x86: s=`long-to-double v${a}, v${bN}`; break;
                case 0x87: s=`float-to-int v${a}, v${bN}`; break;
                case 0x88: s=`float-to-long v${a}, v${bN}`; break;
                case 0x89: s=`float-to-double v${a}, v${bN}`; break;
                case 0x8a: s=`double-to-int v${a}, v${bN}`; break;
                case 0x8b: s=`double-to-long v${a}, v${bN}`; break;
                case 0x8c: s=`double-to-float v${a}, v${bN}`; break;
                case 0x8d: s=`int-to-byte v${a}, v${bN}`; break;
                case 0x8e: s=`int-to-char v${a}, v${bN}`; break;
                case 0x8f: s=`int-to-short v${a}, v${bN}`; break;
                case 0x90: case 0x91: case 0x92: case 0x93: case 0x94: case 0x95:
                case 0x96: case 0x97: case 0x98: case 0x99: case 0x9a: case 0x9b:
                case 0x9c: case 0x9d: case 0x9e: case 0x9f: case 0xa0: case 0xa1:
                case 0xa2: case 0xa3: case 0xa4: case 0xa5: case 0xa6: case 0xa7:
                case 0xa8: case 0xa9: case 0xaa: case 0xab: case 0xac: case 0xad:
                case 0xae: case 0xaf: {
                    const NS=['add-int','sub-int','mul-int','div-int','rem-int','and-int','or-int','xor-int','shl-int','shr-int','ushr-int','add-long','sub-long','mul-long','div-long','rem-long','and-long','or-long','xor-long','shl-long','shr-long','ushr-long','add-float','sub-float','mul-float','div-float','rem-float','add-double','sub-double','mul-double','div-double','rem-double'];
                    sz=2; const w1=iw(pc+1); s=`${NS[op-0x90]||'op'} v${A}, v${w1&0xFF}, v${(w1>>8)&0xFF}`; break;
                }
                case 0xb0: case 0xb1: case 0xb2: case 0xb3: case 0xb4: case 0xb5:
                case 0xb6: case 0xb7: case 0xb8: case 0xb9: case 0xba: case 0xbb:
                case 0xbc: case 0xbd: case 0xbe: case 0xbf: case 0xc0: case 0xc1:
                case 0xc2: case 0xc3: case 0xc4: case 0xc5: case 0xc6: case 0xc7:
                case 0xc8: case 0xc9: case 0xca: case 0xcb: case 0xcc: case 0xcd:
                case 0xce: case 0xcf: {
                    const NS=['add-int','sub-int','mul-int','div-int','rem-int','and-int','or-int','xor-int','shl-int','shr-int','ushr-int','add-long','sub-long','mul-long','div-long','rem-long','and-long','or-long','xor-long','shl-long','shr-long','ushr-long','add-float','sub-float','mul-float','div-float','rem-float','add-double','sub-double','mul-double','div-double','rem-double'];
                    s=`${NS[op-0xb0]||'op'}/2addr v${a}, v${bN}`; break;
                }
                case 0xd0: case 0xd1: case 0xd2: case 0xd3: case 0xd4: case 0xd5: case 0xd6: case 0xd7: {
                    const NS=['add-int','rsub-int','mul-int','div-int','rem-int','and-int','or-int','xor-int'];
                    sz=2; s=`${NS[op-0xd0]||'op'}/lit16 v${a}, v${bN}, #${sw(pc+1)}`; break;
                }
                case 0xd8: case 0xd9: case 0xda: case 0xdb: case 0xdc: case 0xdd:
                case 0xde: case 0xdf: case 0xe0: case 0xe1: case 0xe2: {
                    const NS=['add-int','rsub-int','mul-int','div-int','rem-int','and-int','or-int','xor-int','shl-int','shr-int','ushr-int'];
                    sz=2; const w1=iw(pc+1); const l8=(w1>>8)&0xFF; const sl8=l8>=128?l8-256:l8;
                    s=`${NS[op-0xd8]||'op'}/lit8 v${A}, v${w1&0xFF}, #${sl8}`; break;
                }
                default:
                    s=`# 0x${op.toString(16).padStart(2,'0')} (unknown)`;
                    break;
            }
            out.push(`    ${s}`);
            pc += sz;
        }
        if (pc < insn_count) out.push(`    # ... ${insn_count - pc} more instructions (capped)`);
        return out.join('\n');
    } catch(e) { return `    # disassembly error: ${e.message}`; }
}

function decompileToJava(buf, co, strings, types, methods, fields, totalRegs, paramCount, isStatic) {
    try {
        if (!co || !buf) return '        // abstract / native\n';
        const ab = buf instanceof ArrayBuffer ? buf : buf.buffer;
        const v = new DataView(ab);
        const b = new Uint8Array(ab);
        if (co + 16 > b.length) return '        // invalid bytecode offset\n';
        const u16 = o => v.getUint16(o, true);
        const i16 = o => v.getInt16(o, true);
        const u32 = o => v.getUint32(o, true);
        const regCount = u16(co);
        const insn_count = u32(co + 12);
        const base = co + 16;
        if (base + insn_count * 2 > b.length) return '        // truncated bytecode\n';
        if (insn_count > 500) return `        // Method too large for browser decompilation (${insn_count} instructions)\n`;
        const iw = i => u16(base + i * 2);
        const sw = i => i16(base + i * 2);

        const resolveMethod = i => {
            if (i >= methods.length) return { cls: '?', name: '?', params: [], ret: 'V' };
            const m = methods[i];
            return { cls: m.cls || '', name: m.name || '?', params: m.paramTypes || [], ret: m.returnType || 'V' };
        };
        const resolveField = i => {
            if (i >= fields.length) return { cls: '?', name: '?', type: '?' };
            const f = fields[i];
            return { cls: f.cls || '', name: f.name || '?', type: f.type || '?' };
        };
        const typeRef = i => i < types.length ? dexTypeToJava(types[i]) : `type_${i}`;
        const strRef = i => {
            if (i >= strings.length) return `"string_${i}"`;
            return `"${strings[i].replace(/\\/g,'\\\\').replace(/"/g,'\\"').replace(/\n/g,'\\n').replace(/\r/g,'\\r').slice(0,200)}"`;
        };

        const ir = [];
        let pc = 0, itr = 0;
        while (pc < insn_count && itr++ < 4000) {
            const w0 = iw(pc);
            const op = w0 & 0xFF;
            const A = (w0 >> 8) & 0xFF;
            const a = (w0 >> 8) & 0xF;
            const bN = (w0 >> 12) & 0xF;
            const insn = { pc, op, sz: 1 };
            switch (op) {
                case 0x00: insn.type = 'nop'; break;
                case 0x01: insn.type = 'move'; insn.dst = a; insn.src = bN; break;
                case 0x02: insn.sz = 2; insn.type = 'move'; insn.dst = A; insn.src = iw(pc+1); break;
                case 0x03: insn.sz = 3; insn.type = 'move'; insn.dst = iw(pc+1); insn.src = iw(pc+2); break;
                case 0x04: insn.type = 'move'; insn.dst = a; insn.src = bN; break;
                case 0x05: insn.sz = 2; insn.type = 'move'; insn.dst = A; insn.src = iw(pc+1); break;
                case 0x06: insn.sz = 3; insn.type = 'move'; insn.dst = iw(pc+1); insn.src = iw(pc+2); break;
                case 0x07: insn.type = 'move'; insn.dst = a; insn.src = bN; break;
                case 0x08: insn.sz = 2; insn.type = 'move'; insn.dst = A; insn.src = iw(pc+1); break;
                case 0x09: insn.sz = 3; insn.type = 'move'; insn.dst = iw(pc+1); insn.src = iw(pc+2); break;
                case 0x0a: insn.type = 'move_result'; insn.dst = A; break;
                case 0x0b: insn.type = 'move_result'; insn.dst = A; break;
                case 0x0c: insn.type = 'move_result'; insn.dst = A; break;
                case 0x0d: insn.type = 'move_exception'; insn.dst = A; break;
                case 0x0e: insn.type = 'return_void'; break;
                case 0x0f: insn.type = 'return'; insn.src = A; break;
                case 0x10: insn.type = 'return'; insn.src = A; break;
                case 0x11: insn.type = 'return'; insn.src = A; break;
                case 0x12: { const lit = (bN & 8) ? bN - 16 : bN; insn.type = 'const'; insn.dst = a; insn.literal = lit; break; }
                case 0x13: insn.sz = 2; insn.type = 'const'; insn.dst = A; insn.literal = sw(pc+1); break;
                case 0x14: insn.sz = 3; insn.type = 'const'; insn.dst = A; insn.literal = (iw(pc+2) << 16) | iw(pc+1); break;
                case 0x15: insn.sz = 2; insn.type = 'const'; insn.dst = A; insn.literal = iw(pc+1) << 16; break;
                case 0x16: insn.sz = 2; insn.type = 'const_wide'; insn.dst = A; insn.literal = sw(pc+1); break;
                case 0x17: insn.sz = 3; insn.type = 'const_wide'; insn.dst = A; insn.literal = (iw(pc+2) << 16) | iw(pc+1); break;
                case 0x18: insn.sz = 5; insn.type = 'const_wide'; insn.dst = A; insn.literal = 0; break;
                case 0x19: insn.sz = 2; insn.type = 'const_wide'; insn.dst = A; insn.literal = 0; break;
                case 0x1a: insn.sz = 2; insn.type = 'const_string'; insn.dst = A; insn.stringIdx = iw(pc+1); break;
                case 0x1b: insn.sz = 3; insn.type = 'const_string'; insn.dst = A; insn.stringIdx = (iw(pc+2) << 16) | iw(pc+1); break;
                case 0x1c: insn.sz = 2; insn.type = 'const_class'; insn.dst = A; insn.typeIdx = iw(pc+1); break;
                case 0x1d: insn.type = 'monitor_enter'; insn.src = A; break;
                case 0x1e: insn.type = 'monitor_exit'; insn.src = A; break;
                case 0x1f: insn.sz = 2; insn.type = 'check_cast'; insn.dst = A; insn.typeIdx = iw(pc+1); break;
                case 0x20: insn.sz = 2; insn.type = 'instance_of'; insn.dst = a; insn.src = bN; insn.typeIdx = iw(pc+1); break;
                case 0x21: insn.type = 'array_length'; insn.dst = a; insn.src = bN; break;
                case 0x22: insn.sz = 2; insn.type = 'new_instance'; insn.dst = A; insn.typeIdx = iw(pc+1); break;
                case 0x23: insn.sz = 2; insn.type = 'new_array'; insn.dst = a; insn.src = bN; insn.typeIdx = iw(pc+1); break;
                case 0x24: { insn.sz = 3; const cnt = (w0 >> 12) & 0xF; const w2 = iw(pc+2);
                    insn.type = 'filled_new_array'; insn.typeIdx = iw(pc+1);
                    insn.args = [w2&0xF,(w2>>4)&0xF,(w2>>8)&0xF,(w2>>12)&0xF,A].slice(0,cnt); break; }
                case 0x25: { insn.sz = 3; insn.type = 'filled_new_array_range'; insn.typeIdx = iw(pc+1);
                    const start = iw(pc+2); insn.args = []; for (let r = 0; r < A; r++) insn.args.push(start+r); break; }
                case 0x26: insn.sz = 3; insn.type = 'fill_array_data'; insn.dst = A; break;
                case 0x27: insn.type = 'throw'; insn.src = A; break;
                case 0x28: { const o8 = (A >= 128 ? A - 256 : A); insn.type = 'goto'; insn.target = pc + o8; break; }
                case 0x29: insn.sz = 2; insn.type = 'goto'; insn.target = pc + sw(pc+1); break;
                case 0x2a: insn.sz = 3; insn.type = 'goto'; insn.target = pc + ((iw(pc+2) << 16) | iw(pc+1)); break;
                case 0x2b: insn.sz = 2; insn.type = 'switch'; insn.src = A; break;
                case 0x2c: insn.sz = 2; insn.type = 'switch'; insn.src = A; break;
                case 0x2d: case 0x2e: case 0x2f: case 0x30: case 0x31: {
                    insn.sz = 2; const w1 = iw(pc+1);
                    insn.type = 'cmp'; insn.dst = A; insn.srcA = w1 & 0xFF; insn.srcB = (w1 >> 8) & 0xFF; break;
                }
                case 0x32: case 0x33: case 0x34: case 0x35: case 0x36: case 0x37: {
                    insn.sz = 2; insn.type = 'if';
                    const CMP = ['==','!=','<','>=','>','<='];
                    insn.cmp = CMP[op - 0x32]; insn.srcA = a; insn.srcB = bN; insn.target = pc + sw(pc+1); break;
                }
                case 0x38: case 0x39: case 0x3a: case 0x3b: case 0x3c: case 0x3d: {
                    insn.sz = 2; insn.type = 'ifz';
                    const CMP = ['==','!=','<','>=','>','<='];
                    insn.cmp = CMP[op - 0x38]; insn.src = A; insn.target = pc + sw(pc+1); break;
                }
                case 0x44: case 0x45: case 0x46: case 0x47: case 0x48: case 0x49: case 0x4a: {
                    insn.sz = 2; const w1 = iw(pc+1);
                    insn.type = 'aget'; insn.dst = A; insn.arr = w1 & 0xFF; insn.idx = (w1 >> 8) & 0xFF; break;
                }
                case 0x4b: case 0x4c: case 0x4d: case 0x4e: case 0x4f: case 0x50: case 0x51: {
                    insn.sz = 2; const w1 = iw(pc+1);
                    insn.type = 'aput'; insn.src = A; insn.arr = w1 & 0xFF; insn.idx = (w1 >> 8) & 0xFF; break;
                }
                case 0x52: case 0x53: case 0x54: case 0x55: case 0x56: case 0x57: case 0x58: {
                    insn.sz = 2; insn.type = 'iget'; insn.dst = a; insn.obj = bN; insn.fieldIdx = iw(pc+1); break;
                }
                case 0x59: case 0x5a: case 0x5b: case 0x5c: case 0x5d: case 0x5e: case 0x5f: {
                    insn.sz = 2; insn.type = 'iput'; insn.src = a; insn.obj = bN; insn.fieldIdx = iw(pc+1); break;
                }
                case 0x60: case 0x61: case 0x62: case 0x63: case 0x64: case 0x65: case 0x66: {
                    insn.sz = 2; insn.type = 'sget'; insn.dst = A; insn.fieldIdx = iw(pc+1); break;
                }
                case 0x67: case 0x68: case 0x69: case 0x6a: case 0x6b: case 0x6c: case 0x6d: {
                    insn.sz = 2; insn.type = 'sput'; insn.src = A; insn.fieldIdx = iw(pc+1); break;
                }
                case 0x6e: case 0x6f: case 0x70: case 0x71: case 0x72: {
                    insn.sz = 3; const w1 = iw(pc+1); const w2 = iw(pc+2);
                    const cnt = (w0 >> 12) & 0xF;
                    const KINDS = ['virtual','super','direct','static','interface'];
                    insn.type = 'invoke'; insn.kind = KINDS[op - 0x6e]; insn.methodIdx = w1;
                    insn.args = [w2&0xF,(w2>>4)&0xF,(w2>>8)&0xF,(w2>>12)&0xF,(w0>>8)&0xF].slice(0,cnt);
                    break;
                }
                case 0x74: case 0x75: case 0x76: case 0x77: case 0x78: {
                    insn.sz = 3; const w1 = iw(pc+1); const w2 = iw(pc+2);
                    const KINDS = ['virtual','super','direct','static','interface'];
                    insn.type = 'invoke'; insn.kind = KINDS[op - 0x74]; insn.methodIdx = w1;
                    insn.args = []; for (let r = 0; r < A; r++) insn.args.push(w2 + r);
                    break;
                }
                case 0x7b: insn.type = 'unary'; insn.dst = a; insn.src = bN; insn.uop = '-'; break;
                case 0x7c: insn.type = 'unary'; insn.dst = a; insn.src = bN; insn.uop = '~'; break;
                case 0x7d: insn.type = 'unary'; insn.dst = a; insn.src = bN; insn.uop = '-'; break;
                case 0x7e: insn.type = 'unary'; insn.dst = a; insn.src = bN; insn.uop = '~'; break;
                case 0x7f: insn.type = 'unary'; insn.dst = a; insn.src = bN; insn.uop = '-'; break;
                case 0x80: insn.type = 'unary'; insn.dst = a; insn.src = bN; insn.uop = '-'; break;
                case 0x81: case 0x82: case 0x83: case 0x84: case 0x85: case 0x86:
                case 0x87: case 0x88: case 0x89: case 0x8a: case 0x8b: case 0x8c: {
                    const CASTS = ['(long)','(float)','(double)','(int)','(float)','(double)',
                                   '(int)','(long)','(double)','(int)','(long)','(float)'];
                    insn.type = 'cast'; insn.dst = a; insn.src = bN; insn.castTo = CASTS[op-0x81]; break;
                }
                case 0x8d: insn.type = 'cast'; insn.dst = a; insn.src = bN; insn.castTo = '(byte)'; break;
                case 0x8e: insn.type = 'cast'; insn.dst = a; insn.src = bN; insn.castTo = '(char)'; break;
                case 0x8f: insn.type = 'cast'; insn.dst = a; insn.src = bN; insn.castTo = '(short)'; break;
                case 0x90: case 0x91: case 0x92: case 0x93: case 0x94: case 0x95:
                case 0x96: case 0x97: case 0x98: case 0x99: case 0x9a: case 0x9b:
                case 0x9c: case 0x9d: case 0x9e: case 0x9f: case 0xa0: case 0xa1:
                case 0xa2: case 0xa3: case 0xa4: case 0xa5: case 0xa6: case 0xa7:
                case 0xa8: case 0xa9: case 0xaa: case 0xab: case 0xac: case 0xad:
                case 0xae: case 0xaf: {
                    const OPS = ['+','-','*','/',  '%','&','|','^','<<','>>','>>>',
                                 '+','-','*','/',  '%','&','|','^','<<','>>','>>>',
                                 '+','-','*','/',  '%',
                                 '+','-','*','/',  '%'];
                    insn.sz = 2; const w1 = iw(pc+1);
                    insn.type = 'binop'; insn.dst = A; insn.srcA = w1 & 0xFF; insn.srcB = (w1 >> 8) & 0xFF;
                    insn.bop = OPS[op - 0x90] || '+'; break;
                }
                case 0xb0: case 0xb1: case 0xb2: case 0xb3: case 0xb4: case 0xb5:
                case 0xb6: case 0xb7: case 0xb8: case 0xb9: case 0xba: case 0xbb:
                case 0xbc: case 0xbd: case 0xbe: case 0xbf: case 0xc0: case 0xc1:
                case 0xc2: case 0xc3: case 0xc4: case 0xc5: case 0xc6: case 0xc7:
                case 0xc8: case 0xc9: case 0xca: case 0xcb: case 0xcc: case 0xcd:
                case 0xce: case 0xcf: {
                    const OPS = ['+','-','*','/',  '%','&','|','^','<<','>>','>>>',
                                 '+','-','*','/',  '%','&','|','^','<<','>>','>>>',
                                 '+','-','*','/',  '%',
                                 '+','-','*','/',  '%'];
                    insn.type = 'binop2addr'; insn.dst = a; insn.srcB = bN;
                    insn.bop = OPS[op - 0xb0] || '+'; break;
                }
                case 0xd0: case 0xd1: case 0xd2: case 0xd3: case 0xd4: case 0xd5: case 0xd6: case 0xd7: {
                    const OPS = ['+','-','*','/','%','&','|','^'];
                    insn.sz = 2; insn.type = 'binop_lit'; insn.dst = a; insn.src = bN; insn.literal = sw(pc+1);
                    insn.bop = OPS[op - 0xd0] || '+'; break;
                }
                case 0xd8: case 0xd9: case 0xda: case 0xdb: case 0xdc: case 0xdd:
                case 0xde: case 0xdf: case 0xe0: case 0xe1: case 0xe2: {
                    const OPS = ['+','-','*','/','%','&','|','^','<<','>>','>>>'];
                    insn.sz = 2; const w1 = iw(pc+1);
                    const l8 = (w1 >> 8) & 0xFF; const sl8 = l8 >= 128 ? l8 - 256 : l8;
                    insn.type = 'binop_lit'; insn.dst = A; insn.src = w1 & 0xFF; insn.literal = sl8;
                    insn.bop = OPS[op - 0xd8] || '+'; break;
                }
                default:
                    insn.type = 'unknown'; insn.raw = op; break;
            }
            ir.push(insn);
            pc += insn.sz;
        }

        const R = new Map();
        const firstParam = regCount - paramCount;
        let paramIdx = 0;
        if (!isStatic) {
            R.set(firstParam, { expr: 'this', type: 'self', assignIdx: -1, useCount: 99 });
            paramIdx = 1;
        }
        for (let p = paramIdx; p < paramCount; p++) {
            R.set(firstParam + p, { expr: `arg${p - (isStatic ? 0 : 1)}`, type: 'param', assignIdx: -1, useCount: 99 });
        }

        const reg = n => {
            const r = R.get(n);
            if (r) { r.useCount++; return r.expr; }
            return `v${n}`;
        };
        const setReg = (n, expr, type, idx) => {
            R.set(n, { expr, type: type || 'unknown', assignIdx: idx, useCount: 0 });
        };

        const newInstanceMap = new Map();
        const constructorInits = new Set();
        for (let i = 0; i < ir.length; i++) {
            if (ir[i].type === 'new_instance') {
                newInstanceMap.set(ir[i].dst, { typeIdx: ir[i].typeIdx, irIdx: i });
            }
            if (ir[i].type === 'invoke' && ir[i].kind === 'direct') {
                const m = resolveMethod(ir[i].methodIdx);
                if (m.name === '<init>' && ir[i].args.length > 0) {
                    const objReg = ir[i].args[0];
                    if (newInstanceMap.has(objReg)) {
                        ir[i]._constructorFor = objReg;
                        ir[i]._constructorType = newInstanceMap.get(objReg).typeIdx;
                        ir[i]._newInstanceIdx = newInstanceMap.get(objReg).irIdx;
                        constructorInits.add(i);
                    }
                }
            }
        }

        const branchTargets = new Map();
        for (let i = 0; i < ir.length; i++) {
            const ins = ir[i];
            if (ins.type === 'if' || ins.type === 'ifz') {
                if (ins.target > ins.pc) {
                    branchTargets.set(ins.target, 'if_close');
                } else {
                    branchTargets.set(ins.target, 'while_start');
                }
            }
            if (ins.type === 'goto' && ins.target < ins.pc) {
                branchTargets.set(ins.target, 'loop_start');
            }
        }

        const pcToIdx = new Map();
        for (let i = 0; i < ir.length; i++) pcToIdx.set(ir[i].pc, i);

        const peekMoveResult = (idx) => {
            if (idx + 1 < ir.length && ir[idx + 1].type === 'move_result') return ir[idx + 1].dst;
            return -1;
        };

        const lines = [];
        const I = n => '        ' + '    '.repeat(n);
        let indent = 0;
        const skipSet = new Set();
        for (const [, info] of newInstanceMap) {
            for (const ci of constructorInits) {
                if (ir[ci]._newInstanceIdx === info.irIdx) skipSet.add(info.irIdx);
            }
        }

        for (let i = 0; i < ir.length; i++) {
            const ins = ir[i];
            if (skipSet.has(i)) continue;

            const bt = branchTargets.get(ins.pc);
            if (bt === 'if_close') {
                if (indent > 0) indent--;
                lines.push(I(indent) + '}');
            }
            if (bt === 'while_start' || bt === 'loop_start') {
                lines.push(I(indent) + 'while (true) {');
                indent++;
            }

            switch (ins.type) {
                case 'nop': break;

                case 'move':
                    setReg(ins.dst, reg(ins.src), 'moved', i);
                    break;

                case 'move_result':
                    if (!skipSet.has(i)) {
                        setReg(ins.dst, '/* move-result */', 'unknown', i);
                    }
                    break;

                case 'move_exception':
                    setReg(ins.dst, 'ex', 'exception', i);
                    lines.push(I(indent) + `// catch exception → v${ins.dst}`);
                    break;

                case 'return_void':
                    lines.push(I(indent) + 'return;');
                    break;

                case 'return':
                    lines.push(I(indent) + `return ${reg(ins.src)};`);
                    break;

                case 'const':
                    setReg(ins.dst, ins.literal === 0 ? '0' : String(ins.literal), 'int', i);
                    break;

                case 'const_wide':
                    setReg(ins.dst, ins.literal === 0 ? '0L' : ins.literal + 'L', 'long', i);
                    break;

                case 'const_string':
                    setReg(ins.dst, strRef(ins.stringIdx), 'String', i);
                    break;

                case 'const_class':
                    setReg(ins.dst, typeRef(ins.typeIdx) + '.class', 'Class', i);
                    break;

                case 'monitor_enter':
                    lines.push(I(indent) + `synchronized (${reg(ins.src)}) {`);
                    indent++;
                    break;

                case 'monitor_exit':
                    if (indent > 0) indent--;
                    lines.push(I(indent) + '}');
                    break;

                case 'check_cast': {
                    const t = typeRef(ins.typeIdx);
                    const prev = R.get(ins.dst);
                    if (prev) {
                        setReg(ins.dst, `(${t}) ${prev.expr}`, t, i);
                    } else {
                        setReg(ins.dst, `(${t}) v${ins.dst}`, t, i);
                    }
                    break;
                }

                case 'instance_of': {
                    const t = typeRef(ins.typeIdx);
                    setReg(ins.dst, `${reg(ins.src)} instanceof ${t}`, 'boolean', i);
                    break;
                }

                case 'array_length':
                    setReg(ins.dst, `${reg(ins.src)}.length`, 'int', i);
                    break;

                case 'new_instance':
                    setReg(ins.dst, `new ${typeRef(ins.typeIdx)}()`, typeRef(ins.typeIdx), i);
                    break;

                case 'new_array': {
                    const t = typeRef(ins.typeIdx);
                    setReg(ins.dst, `new ${t.replace('[]','')}[${reg(ins.src)}]`, t, i);
                    break;
                }

                case 'filled_new_array': case 'filled_new_array_range': {
                    const t = typeRef(ins.typeIdx);
                    const vals = (ins.args || []).map(r => reg(r)).join(', ');
                    const mr = peekMoveResult(i);
                    if (mr >= 0) {
                        setReg(mr, `new ${t} {${vals}}`, t, i);
                        skipSet.add(i + 1);
                    } else {
                        lines.push(I(indent) + `new ${t} {${vals}};`);
                    }
                    break;
                }

                case 'fill_array_data':
                    lines.push(I(indent) + `// fill-array-data v${ins.dst}`);
                    break;

                case 'throw':
                    lines.push(I(indent) + `throw ${reg(ins.src)};`);
                    break;

                case 'goto': {
                    if (ins.target < ins.pc) {
                        if (indent > 0) {
                            indent--;
                            lines.push(I(indent) + '}');
                        } else {
                            lines.push(I(indent) + `continue;`);
                        }
                    } else {
                        lines.push(I(indent) + `break;`);
                    }
                    break;
                }

                case 'switch':
                    lines.push(I(indent) + `switch (${reg(ins.src)}) { /* switch table */ }`);
                    break;

                case 'cmp':
                    setReg(ins.dst, `compare(${reg(ins.srcA)}, ${reg(ins.srcB)})`, 'int', i);
                    break;

                case 'if': {
                    const INV = {'==':'!=','!=':'==','<':'>=','>=':'<','>':'<=','<=':'>'};
                    if (ins.target > ins.pc) {
                        const cond = INV[ins.cmp] || ins.cmp;
                        lines.push(I(indent) + `if (${reg(ins.srcA)} ${cond} ${reg(ins.srcB)}) {`);
                        indent++;
                    } else {
                        lines.push(I(indent) + `if (${reg(ins.srcA)} ${ins.cmp} ${reg(ins.srcB)}) break;`);
                    }
                    break;
                }

                case 'ifz': {
                    const INV = {'==':'!=','!=':'==','<':'>=','>=':'<','>':'<=','<=':'>'};
                    const val = reg(ins.src);
                    const zeroExpr = (cmp) => {
                        if (cmp === '!=' || cmp === '==') return `${val} ${cmp} null`;
                        return `${val} ${cmp} 0`;
                    };
                    if (ins.target > ins.pc) {
                        const cond = INV[ins.cmp] || ins.cmp;
                        lines.push(I(indent) + `if (${zeroExpr(cond)}) {`);
                        indent++;
                    } else {
                        lines.push(I(indent) + `if (${zeroExpr(ins.cmp)}) break;`);
                    }
                    break;
                }

                case 'aget':
                    setReg(ins.dst, `${reg(ins.arr)}[${reg(ins.idx)}]`, 'element', i);
                    break;

                case 'aput':
                    lines.push(I(indent) + `${reg(ins.arr)}[${reg(ins.idx)}] = ${reg(ins.src)};`);
                    break;

                case 'iget': {
                    const f = resolveField(ins.fieldIdx);
                    const objExpr = reg(ins.obj);
                    setReg(ins.dst, `${objExpr}.${f.name}`, dexTypeToJava(f.type), i);
                    break;
                }

                case 'iput': {
                    const f = resolveField(ins.fieldIdx);
                    const objExpr = reg(ins.obj);
                    lines.push(I(indent) + `${objExpr}.${f.name} = ${reg(ins.src)};`);
                    break;
                }

                case 'sget': {
                    const f = resolveField(ins.fieldIdx);
                    const clsName = dexTypeToJava(f.cls);
                    setReg(ins.dst, `${clsName}.${f.name}`, dexTypeToJava(f.type), i);
                    break;
                }

                case 'sput': {
                    const f = resolveField(ins.fieldIdx);
                    const clsName = dexTypeToJava(f.cls);
                    lines.push(I(indent) + `${clsName}.${f.name} = ${reg(ins.src)};`);
                    break;
                }

                case 'invoke': {
                    const m = resolveMethod(ins.methodIdx);
                    const isInit = m.name === '<init>';
                    const isStaticCall = ins.kind === 'static';

                    if (constructorInits.has(i) && isInit) {
                        const objReg = ins.args[0];
                        const t = typeRef(ins._constructorType);
                        const argExprs = ins.args.slice(1).map(r => reg(r)).join(', ');
                        setReg(objReg, `new ${t}(${argExprs})`, t, i);
                        lines.push(I(indent) + `${t} v${objReg} = new ${t}(${argExprs});`);
                        break;
                    }

                    let callExpr;
                    if (isStaticCall) {
                        const clsName = dexTypeToJava(m.cls);
                        const argExprs = ins.args.map(r => reg(r)).join(', ');
                        callExpr = `${clsName}.${m.name}(${argExprs})`;
                    } else if (isInit) {
                        const objExpr = ins.args.length > 0 ? reg(ins.args[0]) : 'this';
                        const argExprs = ins.args.slice(1).map(r => reg(r)).join(', ');
                        if (objExpr === 'this') {
                            callExpr = `super(${argExprs})`;
                        } else {
                            callExpr = `${objExpr}.<init>(${argExprs})`;
                        }
                    } else {
                        const objExpr = ins.args.length > 0 ? reg(ins.args[0]) : '?';
                        const argExprs = ins.args.slice(1).map(r => reg(r)).join(', ');
                        callExpr = `${objExpr}.${m.name}(${argExprs})`;
                    }

                    const mr = peekMoveResult(i);
                    if (mr >= 0) {
                        setReg(mr, callExpr, dexTypeToJava(m.ret), i);
                        skipSet.add(i + 1);
                        if (m.ret !== 'V') {
                            lines.push(I(indent) + `${dexTypeToJava(m.ret)} v${mr} = ${callExpr};`);
                        } else {
                            lines.push(I(indent) + `${callExpr};`);
                        }
                    } else {
                        lines.push(I(indent) + `${callExpr};`);
                    }
                    break;
                }

                case 'unary':
                    setReg(ins.dst, `${ins.uop}${reg(ins.src)}`, 'numeric', i);
                    lines.push(I(indent) + `v${ins.dst} = ${ins.uop}${reg(ins.src)};`);
                    break;

                case 'cast':
                    setReg(ins.dst, `${ins.castTo} ${reg(ins.src)}`, ins.castTo.replace(/[()]/g,''), i);
                    break;

                case 'binop': {
                    const expr = `${reg(ins.srcA)} ${ins.bop} ${reg(ins.srcB)}`;
                    setReg(ins.dst, expr, 'numeric', i);
                    lines.push(I(indent) + `v${ins.dst} = ${expr};`);
                    break;
                }

                case 'binop2addr': {
                    const expr = `${reg(ins.dst)} ${ins.bop} ${reg(ins.srcB)}`;
                    lines.push(I(indent) + `v${ins.dst} = ${expr};`);
                    setReg(ins.dst, `v${ins.dst}`, 'numeric', i);
                    break;
                }

                case 'binop_lit': {
                    const expr = `${reg(ins.src)} ${ins.bop} ${ins.literal}`;
                    setReg(ins.dst, expr, 'numeric', i);
                    lines.push(I(indent) + `v${ins.dst} = ${expr};`);
                    break;
                }

                case 'unknown':
                    lines.push(I(indent) + `// unknown opcode 0x${ins.raw.toString(16)}`);
                    break;

                default: break;
            }
        }

        while (indent > 0) { indent--; lines.push(I(indent) + '}'); }

        return lines.length > 0 ? lines.join('\n') + '\n' : '        // empty method\n';
    } catch (e) {
        return `        // decompilation error: ${e.message}\n`;
    }
}

function generateSmaliView(cls, buf, allStrings, allTypes, allMethods, allFields) {
    const L = [];
    L.push(`.class ${smaliFlags(cls.flags)} ${cls.name || ''}`);
    if (cls.superName) L.push(`.super ${cls.superName}`);
    if (cls.srcFile)   L.push(`.source "${cls.srcFile}"`);
    for (const iface of (cls.interfaces || [])) L.push(`.implements ${iface}`);
    L.push('');
    const sF = (cls.fields||[]).filter(f => f.isStatic);
    const iF = (cls.fields||[]).filter(f => !f.isStatic);
    if (sF.length) {
        L.push('# --- Static Fields ---------------------------------');
        for (const f of sF) L.push(`.field ${smaliFlags(f.flags)} ${f.name}:${f.type}`);
        L.push('');
    }
    if (iF.length) {
        L.push('# --- Instance Fields -------------------------------');
        for (const f of iF) L.push(`.field ${smaliFlags(f.flags)} ${f.name}:${f.type}`);
        L.push('');
    }
    for (const m of (cls.methods||[]).slice(0, 80)) {
        const params = (m.paramTypes||[]).join('');
        const ret    = m.returnType || 'V';
        L.push(`.method ${smaliFlags(m.af||0)} ${m.name}(${params})${ret}`);
        L.push(disassembleCode(buf, m.co, allStrings, allTypes, allMethods, allFields));
        L.push('.end method');
        L.push('');
    }
    return L.join('\n');
}

// unwrapApkContainer detects a split-APK container (.apks from `bundletool
// build-apks`, or .xapk from APKPure) and extracts the base APK's bytes so the
// rest of the pipeline can analyze it exactly like a plain .apk. Both formats
// are themselves zip files wrapping a real base .apk one level deeper — without
// this, AndroidManifest.xml lookup at the container root silently finds nothing
// and the whole analysis comes back empty.
//   .apks (bundletool): universal.apk (single-APK mode) OR splits/base-master.apk
//                        / splits/base.apk (default split mode) at the root.
//   .xapk (APKPure):     a root-level manifest.json plus one or more root-level
//                        *.apk files; the base APK is the one NOT prefixed
//                        "config." (those are density/ABI/language splits).
// If nothing recognizable is found, returns the original buffer unchanged so
// existing behavior (attempt analysis, warn if no manifest) is preserved.
async function unwrapApkContainer(arrayBuffer, fileName) {
    const notAContainer = { buffer: arrayBuffer, containerFormat: null, entryName: null };
    try {
        const outer = await JSZip.loadAsync(arrayBuffer);
        if (outer.file('AndroidManifest.xml')) return notAContainer; // already a plain APK

        const paths = Object.keys(outer.files).filter(p => !outer.files[p].dir);
        const rootApks = paths.filter(p => /^[^/]+\.apk$/i.test(p));

        // bundletool .apks
        let entry = paths.find(p => p === 'universal.apk')
            || paths.find(p => p === 'splits/base-master.apk')
            || paths.find(p => p === 'splits/base.apk')
            || paths.find(p => /^splits\/base[-.]master\.apk$/i.test(p));
        let format = entry ? 'bundletool .apks' : null;

        // APKPure .xapk: prefer a root .apk not named like a config/density/abi/lang split
        if (!entry && rootApks.length) {
            entry = rootApks.find(p => !/^config\./i.test(p)) || rootApks[0];
            format = 'APKPure .xapk';
        }

        if (!entry) return notAContainer;

        const innerBuf = await outer.file(entry).async('arraybuffer');
        // Sanity check: the extracted entry must itself contain a manifest, or this
        // guess was wrong -- fall back rather than silently analyzing garbage.
        const innerZip = await JSZip.loadAsync(innerBuf);
        if (!innerZip.file('AndroidManifest.xml')) return notAContainer;

        return { buffer: innerBuf, containerFormat: format, entryName: entry };
    } catch (e) {
        return notAContainer; // corrupt/unrecognized container -- fall through, don't crash
    }
}

async function analyzeAPK(arrayBuffer, fileMeta, opts) {
    opts = opts || {};
    const onProgress = opts.onProgress || (() => {});
    const Entropy = root.IPAA && root.IPAA.Entropy;

    const R = {
        appInfo: { fileName: fileMeta.name, fileSize: formatSize(fileMeta.size) },
        manifest: null, manifestStr: '', permissions: [], dangerousPerms: [],
        components: { activities: [], services: [], receivers: [], providers: [] },
        certInfo: null, findings: [], files: [], fileTree: {},
        dexFiles: [], trackers: [], nativeLibs: [],
        specialFiles: { dex: [], databases: [], configs: [] },
        strings: [], urls: [], minSdk: null, targetSdk: null, isObfuscated: false,
        smaliTree: {}, dexParsed: [], fileContents: {}, hasV2Sig: false,
        warnings: [],
    };

    onProgress(5, 'Reading APK');
    if (typeof JSZip === 'undefined') throw new Error('JSZip not loaded');

    onProgress(10, 'Detecting file format');
    const unwrapped = await unwrapApkContainer(arrayBuffer, fileMeta.name);
    if (unwrapped.containerFormat) {
        R.appInfo.containerFormat = unwrapped.containerFormat;
        R.appInfo.containerEntry = unwrapped.entryName;
        R.warnings.push(`Detected ${unwrapped.containerFormat} container — analyzing the base APK inside it: ${unwrapped.entryName}`);
    }
    arrayBuffer = unwrapped.buffer; // from here on, arrayBuffer/zip refer to the real base APK

    R.appInfo.sha256 = await sha256hex(arrayBuffer);
    R.appInfo.md5 = await md5hex(arrayBuffer);

    onProgress(14, 'Extracting');
    const zip = await JSZip.loadAsync(arrayBuffer);

    onProgress(18, 'Indexing files');
    for (const [path, entry] of Object.entries(zip.files)) {
        if (entry.dir) continue;
        R.files.push(path);
        const ext = path.split('.').pop().toLowerCase();
        if (ext === 'dex') R.specialFiles.dex.push(path);
        if (ext === 'so') R.nativeLibs.push(path);
        if (['db','sqlite','sqlite3'].includes(ext)) R.specialFiles.databases.push(path);
        if (['json','xml','properties'].includes(ext) && !path.startsWith('META-INF')) R.specialFiles.configs.push(path);
        const parts = path.split('/');
        let cur = R.fileTree;
        for (let i = 0; i < parts.length; i++) {
            const p = parts[i];
            if (i === parts.length - 1) {
                const sz = entry._data && entry._data.uncompressedSize || (entry.options && entry.options.uncompressedSize) || 0;
                cur[p] = { _type: 'file', _path: path, _size: sz };
            } else {
                if (!cur[p]) cur[p] = { _type: 'dir' };
                cur = cur[p];
            }
        }
    }

    onProgress(24, 'Parsing AndroidManifest.xml');
    const mf = zip.file('AndroidManifest.xml');
    if (mf) {
        try {
            const mb = await mf.async('arraybuffer');
            const parser = new AXMLParser(mb);
            R.manifest = parser.parse();
            if (R.manifest) {
                R.manifestStr = '<?xml version="1.0" encoding="utf-8"?>\n' + xmlToStr(R.manifest);
                R.fileContents['AndroidManifest.xml'] = R.manifestStr;
                extractManifestInfo(R);
                R.findings.push(...analyzeManifest(R.manifest));
            } else {
                R.warnings.push('AndroidManifest.xml could not be parsed');
            }
        } catch (e) { R.warnings.push('Manifest parse error: ' + e.message); }
    }

    onProgress(32, 'Analyzing certificate');
    for (const path of Object.keys(zip.files)) {
        if (/META-INF\/.+\.(RSA|DSA|EC)$/i.test(path)) {
            try {
                const cb = await zip.file(path).async('arraybuffer');
                const cp = new CertParser(cb);
                R.certInfo = cp.findCert();
                if (R.certInfo) {
                    if (R.certInfo.isDebug) R.findings.push({ ruleId:'debug_cert', ruleName:'Debug Certificate Used', severity:'issue', description:'APK signed with Android debug key. Debug builds must not be distributed.', cwe:'CWE-321', owasp:'M9', masvs:'CODE-1', file:path, line:null, match:'Debug cert: CN=' + ((R.certInfo.subject && R.certInfo.subject.CN) || '?') });
                    if (R.certInfo.isExpired) R.findings.push({ ruleId:'expired_cert', ruleName:'Expired Signing Certificate', severity:'issue', description:'Signing certificate has expired.', cwe:'CWE-298', owasp:'M3', masvs:'CODE-1', file:path, line:null, match:'Expired: ' + ((R.certInfo.validity && R.certInfo.validity.notAfter) || '?') });
                    if (['MD5withRSA','SHA1withRSA'].includes(R.certInfo.sigAlg)) R.findings.push({ ruleId:'weak_sig', ruleName:'Weak Signature: ' + R.certInfo.sigAlg, severity:'issue', description:R.certInfo.sigAlg + ' is weak. Use SHA256withRSA or SHA256withECDSA.', cwe:'CWE-327', owasp:'M5', masvs:'CODE-1', file:path, line:null, match:'Algorithm: ' + R.certInfo.sigAlg });
                }
                break;
            } catch (e) { R.warnings.push('Cert parse error: ' + e.message); }
        }
    }

    try {
        const hasV1 = R.files.some(f => /^META-INF\/.*\.SF$/i.test(f));
        let hasV2 = false;
        const raw = new Uint8Array(arrayBuffer);
        const searchStart = Math.max(0, raw.length - 4096);
        const magic = [0x41,0x50,0x4B,0x20,0x53,0x69,0x67];
        for (let i = searchStart; i < raw.length - 7; i++) {
            if (raw[i]===magic[0]&&raw[i+1]===magic[1]&&raw[i+2]===magic[2]&&raw[i+3]===magic[3]&&raw[i+4]===magic[4]&&raw[i+5]===magic[5]&&raw[i+6]===magic[6]) { hasV2 = true; break; }
        }
        R.hasV2Sig = hasV2;
        if (hasV1 && !hasV2) {
            R.findings.push({ ruleId:'v1_only_sig', ruleName:'v1 (JAR) Signature Only', severity:'issue',
                description:'Only v1 signing found. Vulnerable to Janus (CVE-2017-13156) on Android < 7. Enable v2/v3.',
                cwe:'CWE-345', owasp:'M8', masvs:'CODE-1', file:'META-INF/', line:null,
                match:'JAR signature only, no APK Signing Block v2/v3' });
        }
    } catch (e) { R.warnings.push('Signature scan error: ' + e.message); }

    onProgress(40, 'Parsing DEX files');
    const allDexStrings = [];
    const dexLimit = Math.min(R.specialFiles.dex.length, 10);
    for (let i = 0; i < dexLimit; i++) {
        const dp = R.specialFiles.dex[i];
        try {
            onProgress(40 + Math.floor(10 * i / dexLimit), 'Parsing ' + dp);
            const db = await zip.file(dp).async('arraybuffer');
            const parser = new DEXParser(db);
            const parsed = parser.parse();
            if (parsed) {
                R.dexParsed.push(Object.assign({ name: dp, buf: db }, parsed));
                allDexStrings.push(...parsed.strings);
                buildSmaliTree(parsed.classes, R.smaliTree, R.dexParsed.length - 1);
                R.dexFiles.push({ name: dp, classes: parsed.classes.length, methods: parsed.methods.length, strings: parsed.strings.length });
            } else {
                R.warnings.push(dp + ' could not be parsed');
            }
        } catch (e) { R.warnings.push(dp + ' parse error: ' + e.message); }
    }

    // Authoritative, uncapped check for Jetpack Navigation deep-link handling —
    // see detectNavDeepLinkHandling for why this can't rely on the per-class
    // decompiled-source scan below.
    if (detectNavDeepLinkHandling(allDexStrings)) {
        R.findings.push({
            ruleId: 'nav_deeplink_ids', ruleName: 'Jetpack Navigation Deep-Link Intent-Extra Handling', severity: 'issue',
            description: 'App bundles Jetpack Navigation’s Intent-extra deep-link mechanism (NavController.handleDeepLink) — its dex string pool contains the library’s android-support-nav:controller:deepLinkIds/deepLinkArgs/deepLinkExtras key constants. These extras are trusted from whatever Intent reaches the NavHost’s activity. If an exported activity hosts this NavController without stripping these extras first, any co-installed app can force navigation to arbitrary destinations by their numeric resource ID, bypassing intended start-destination gating (e.g. login/profile screens). See "Jetpack Navigation Deep-Link Injection" below if this app also declares an exported activity without a permission.',
            cwe: 'CWE-284', owasp: 'M1', masvs: 'PLATFORM-3',
            file: 'classes.dex (string pool)', line: null, match: 'android-support-nav:controller:deepLinkIds',
        });
    }

    onProgress(54, 'Parsing resources');
    const arscFile = zip.file('resources.arsc');
    if (arscFile) {
        try {
            const arscBuf = await arscFile.async('arraybuffer');
            const arscData = parseArsc(arscBuf);
            if (arscData) {
                R.arscData = arscData;
                R.fileContents['resources.arsc'] = renderArsc(arscData);
                const arscContent = arscData.allStrings.join('\n');
                R.findings.push(...analyzeContent(arscContent, 'resources.arsc', ANDROID_RULES));
            }
        } catch (e) { R.warnings.push('resources.arsc parse error: ' + e.message); }
    }

    const allClasses = R.dexParsed.flatMap(d => d.classes);
    if (allClasses.length > 10) {
        const short = allClasses.filter(c => { const s = c.name.replace(/.*\//,'').replace(/;/,''); return s.length <= 2; }).length;
        R.isObfuscated = (short / allClasses.length) > 0.4;
    }
    if (R.isObfuscated) R.findings.push({ ruleId:'obfuscated', ruleName:'Code Obfuscation Active', severity:'secure', description:'ProGuard/R8 obfuscation detected from class name analysis.', cwe:'', owasp:'', masvs:'RESILIENCE-9', file:'classes.dex', line:null, match:'Short class names > 40% of total' });

    onProgress(60, 'Scanning decompiled classes');
    let classesScanned = 0;
    const classScanLimit = 5000;
    let classDecompileErrors = 0;
    for (const dex of R.dexParsed) {
        for (const cls of (dex.classes || []).slice(0, 1000)) {
            if (classesScanned++ > classScanLimit) break;
            const fqn = (cls.name || '').replace(/^L/, '').replace(/;$/, '').replace(/\//g, '.');
            if (!fqn || fqn.length < 3) continue;
            try {
                const javaCode = generateJavaView(cls, dex.buf, dex.strings, dex.types, dex.methods, dex.fields || []);
                R.findings.push(...analyzeContent(javaCode, fqn + '.java', ANDROID_RULES));
            } catch (e) { classDecompileErrors++; }
            if (classesScanned % 200 === 0) {
                onProgress(60 + Math.min(15, Math.floor(classesScanned / 50)), 'Scanned ' + classesScanned + ' classes');
                await yield_();
            }
        }
    }
    if (classDecompileErrors > 0) R.warnings.push(classDecompileErrors + ' class(es) failed to decompile and were skipped');
    R.strings = allDexStrings.filter(s => s.length > 3 && s.length < 300);
    R.urls = R.strings.filter(s => /^https?:\/\//.test(s));

    onProgress(80, 'Scanning resource files');
    const textExts = new Set(['xml','json','properties','yaml','js','html']);
    const priorityFiles = R.files.filter(f =>
        /^res\/values.*\.xml$/i.test(f) ||
        /^res\/xml\/.*\.xml$/i.test(f) ||
        /^assets\/.*\.(json|xml|properties)$/i.test(f)
    );
    const otherTextFiles = R.files.filter(f =>
        !f.startsWith('META-INF/') && !priorityFiles.includes(f) &&
        textExts.has(f.split('.').pop().toLowerCase())
    );
    const textFiles = priorityFiles.concat(otherTextFiles).slice(0, 120);
    for (const path of textFiles) {
        try {
            const ext = path.split('.').pop().toLowerCase();
            let c;
            if (ext === 'xml') {
                const ab = await zip.file(path).async('arraybuffer');
                const bytes = new Uint8Array(ab);
                if (bytes.length > 4 && bytes[0] === 0x03 && bytes[1] === 0x00) {
                    try {
                        const parser = new AXMLParser(ab);
                        const parsed = parser.parse();
                        if (parsed) c = '<?xml version="1.0" encoding="utf-8"?>\n' + xmlToStr(parsed);
                    } catch (pe) {}
                }
                if (!c) c = new TextDecoder('utf-8', { fatal: false }).decode(ab);
            } else {
                c = await zip.file(path).async('string');
            }
            R.fileContents[path] = c;
            R.findings.push(...analyzeContent(c, path, ANDROID_RULES));
            if (Entropy) {
                const secrets = Entropy.detectSecrets(c);
                for (const s of secrets) {
                    s.file = path;
                    s.line = (c.substring(0, s.index).match(/\n/g) || []).length + 1;
                    R.findings.push(s);
                }
            }
        } catch (e) { R.warnings.push('Failed to scan ' + path + ': ' + (e.message || e)); }
    }

    // Correlate Jetpack Navigation deep-link handling with an exported, unprotected
    // activity: this is the exact "forced navigation via deep-link Intent extras"
    // primitive (CWE-284) — a malicious co-installed app can pass
    // android-support-nav:controller:deepLinkIds/deepLinkArgs/deepLinkExtras to
    // force navigation to arbitrary destinations, bypassing session/login gating.
    //
    // A real, in-scope banking app (io.wio.sme) false-positived on this: the marker
    // string was present only because a transitively-bundled library depends on
    // androidx.navigation, but the app itself (a FlutterActivity with
    // flutter_deeplinking_enabled=false) had no res/navigation/ graph at all --
    // there was nothing for handleDeepLink() to actually navigate to. Require an
    // actual navigation-graph resource in the APK before escalating.
    const hasNavGraphResource = (R.files || []).some(f => /^res\/navigation(-[^/]+)?\//i.test(f));
    if (R.findings.some(f => f.ruleId === 'nav_deeplink_ids') && hasNavGraphResource) {
        const exposedActivities = (R.components && R.components.activities || []).filter(a => a.exported && !a.permission);
        if (exposedActivities.length > 0) {
            const names = exposedActivities.map(a => a.name).slice(0, 5).join(', ') + (exposedActivities.length > 5 ? `, +${exposedActivities.length - 5} more` : '');
            R.findings.push({
                ruleId: 'nav_deeplink_forced_navigation',
                ruleName: 'Jetpack Navigation Deep-Link Injection (Forced Navigation) — Verify Manually',
                severity: 'issue',
                description: `This app both uses Jetpack Navigation's deep-link Intent-extra mechanism (NavController.handleDeepLink) AND declares exported activities without a permission: ${names}. If any of these hosts the NavHostFragment, a malicious co-installed app can send an Intent with the "android-support-nav:controller:deepLinkIds" extra set to a destination's numeric resource ID and force navigation there directly — bypassing the graph's start destination (commonly a login/profile gate) and potentially rendering authenticated-only screens while logged out. Verify: decompile with apktool, confirm the activity's layout declares a NavHostFragment/FragmentContainerView, enumerate destination IDs in res/navigation/*.xml, then test with 'adb shell am start -n <pkg>/<activity> --eia "android-support-nav:controller:deepLinkIds" <id>' after a cold start (force-stop first — onNewIntent() often re-guards the warm-start path). Fix: strip android-support-nav:controller:* extras from the launch Intent before the NavController initializes, or re-check session state on entry to sensitive destinations instead of relying on the start destination alone.`,
                cwe: 'CWE-284', owasp: 'M1', masvs: 'PLATFORM-1',
                file: 'AndroidManifest.xml + classes.dex', line: null,
                match: `${exposedActivities.length} exported activit${exposedActivities.length === 1 ? 'y' : 'ies'} + Jetpack Navigation deep-link handling`,
            });
        }
    }

    // provider_query_exposed fires on any ContentResolver.query() call in decompiled
    // code with zero awareness of whether any provider is actually exported --
    // Android forbids other apps from querying a non-exported provider at all, so
    // without a genuinely exported+unprotected provider this can never be
    // exploited by another app. Drop it entirely when none exists (the common case:
    // apps routinely query their own local/non-exported providers as normal code).
    if (R.findings.some(f => f.ruleId === 'provider_query_exposed')) {
        const exposedProviders = (R.components && R.components.providers || []).filter(p => p.exported && !p.permission && !p.readPermission);
        if (exposedProviders.length === 0) {
            R.findings = R.findings.filter(f => f.ruleId !== 'provider_query_exposed');
        }
    }

    onProgress(90, 'Detecting trackers');
    R.trackers = detectTrackers(allDexStrings, R.files);

    onProgress(94, 'Grouping findings');
    const ruleGroups = new Map();
    for (const f of R.findings) {
        if (ruleGroups.has(f.ruleId)) {
            const g = ruleGroups.get(f.ruleId);
            g.count++;
            if (g.instances.length < 500 && f.match) {
                g.instances.push({ match: f.match, file: f.file, line: f.line, confidence: f.confidence, confidenceLabel: f.confidenceLabel, entropy: f.entropy });
            }
        } else {
            ruleGroups.set(f.ruleId, {
                ruleId: f.ruleId, ruleName: f.ruleName, severity: f.severity,
                description: f.description, cwe: f.cwe, owasp: f.owasp, masvs: f.masvs,
                category: f.category || 'other',
                instances: f.match ? [{ match: f.match, file: f.file, line: f.line, confidence: f.confidence, confidenceLabel: f.confidenceLabel, entropy: f.entropy }] : [],
                avgConfidence: f.confidence != null ? f.confidence : 70,
                count: 1,
            });
        }
    }
    const grouped = { issue: [], secure: [], info: [] };
    for (const g of ruleGroups.values()) {
        const sum = g.instances.reduce((acc, i) => acc + (i.confidence != null ? i.confidence : 70), 0);
        g.avgConfidence = Math.round(sum / Math.max(1, g.instances.length));
        if (!grouped[g.severity]) g.severity = 'issue'; // some rules say high or warning; the list, its colours and the exports know these three
        grouped[g.severity].push(g);
    }
    for (const k of Object.keys(grouped)) {
        grouped[k].sort((a, b) => (b.avgConfidence - a.avgConfidence) || (b.instances.length - a.instances.length));
    }

    R.groupedFindings = grouped;
    R.summary = {
        issue: grouped.issue.length,
        secure: grouped.secure.length,
        info: grouped.info.length,
    };
    R.securityScore = computeScore(grouped, R);

    onProgress(100, 'Done');
    return R;
}

function computeScore(grouped, r) {
    let score = 100;
    let penalty = 0;
    let bonus = 0;
    for (const g of (grouped.issue || [])) {
        const conf = (g.avgConfidence != null ? g.avgConfidence : 70) / 100;
        const n = Math.max(1, g.instances && g.instances.length || 1);
        const mult = Math.min(3, 1 + Math.log10(n));
        penalty += 4 * conf * mult;
    }
    for (const g of (grouped.secure || [])) {
        const conf = (g.avgConfidence != null ? g.avgConfidence : 70) / 100;
        bonus += 1.5 * conf;
    }
    penalty = Math.min(penalty, 80);
    bonus = Math.min(bonus, 15);
    score -= penalty;
    score += bonus;
    if (r.certInfo && r.certInfo.isDebug)   score -= 6;
    if (r.certInfo && r.certInfo.isExpired) score -= 4;
    if (r.hasV2Sig === false && r.files && r.files.some(f => /^META-INF\/.*\.SF$/i.test(f))) score -= 3;
    return Math.max(0, Math.min(100, Math.round(score)));
}

const api = {
    AXMLParser, DEXParser, CertParser,
    parseArsc, renderArsc, sdkToVer,
    ANDROID_RULES, DANGEROUS_PERMS, TRACKER_SIGS,
    analyzeManifest, analyzeContent, extractManifestInfo,
    findAll, findFirst, xmlToStr,
    buildSmaliTree, detectTrackers,
    generateJavaView, generateSmaliView, disassembleCode,
    dexTypeToJava, smaliFlags,
    sha256hex, md5hex, formatSize, esc,
    analyzeAPK, unwrapApkContainer,
};

if (typeof module !== 'undefined' && module.exports) module.exports = api;
else { root.APKA = api; }

})(typeof self !== 'undefined' ? self : this);
