const form = document.getElementById('lukket'), field = document.getElementById('kode'), button = form.querySelector('button'), say = (t) => { const p = document.getElementById('svar') ?? document.getElementById('loading'); if (p) p.textContent = t; };
// Telefoner og kopiering kan give store bogstaver, mellemrum eller lange streger.
const tidy = (t) => t.toLowerCase().replace(/[\s`'"]/g, '').replace(/[\u2010-\u2015\u2212]/g, '-');
document.getElementById('vis').onchange = (e) => { field.type = e.target.checked ? 'text' : 'password'; };
const get = async (u) => { const r = await fetch(u, { cache: 'no-cache' }); if (!r.ok) throw new Error('hent'); return r; };
async function open(code) {
  const info = await (await get('./lock.json')).json(), b64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(code), 'PBKDF2', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt: b64(info.salt), iterations: info.iterations }, base, { name: 'AES-GCM', length: 256 }, false, ['decrypt']);
  // En lille prøve afviser en forkert kode, før det store spil hentes.
  try { await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64(info.checkIv) }, key, b64(info.check)); } catch { return null; }
  const packet = async file => {
    if(!/^\.\/spil-[a-zA-Z0-9]+\.bin$/.test(file)) throw Error('Pakke');
    if(!info.storage) return get(file);
    const url=new URL(info.storage);
    if(url.protocol!=='https:'||url.origin!==info.storage) throw Error('Lager');
    const r=await fetch(new URL(file,url),{credentials:'omit',redirect:'error',referrerPolicy:'no-referrer'});
    if(!r.ok) throw Error('hent');
    return r;
  };
  async function download(){
    if(info.more===undefined)return (await packet(info.file)).arrayBuffer();
    const limit=44*1024*1024;
    if(!Array.isArray(info.more)||!info.more.length||info.more.length>7||
      !Number.isSafeInteger(info.size)||Math.ceil(info.size/limit)!==info.more.length+1||
      info.more.some((f,i)=>f!==info.file.replace('.bin','p'+(i+1)+'.bin')))throw Error('Pakke');
    const target=new Uint8Array(info.size);
    let offset=0;
    for(const f of [info.file,...info.more]){
      const chunk=await (await packet(f)).arrayBuffer();
      if(chunk.byteLength!==Math.min(limit,target.length-offset))throw Error('Pakke');
      target.set(new Uint8Array(chunk),offset);offset+=chunk.byteLength;
    }
    return target;
  }
  const data=await download();
  const all=new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: b64(info.iv) }, key, data));
  const n=new DataView(all.buffer).getUint32(0), header=JSON.parse(new TextDecoder().decode(all.subarray(4,4+n)));
  if(Array.isArray(header))return {files:header,all:all.subarray(4+n)};
  // Læs billedreferencen fra den autentificerede hovedpakke, ikke fra cachen.
  const {media,files}=header;
  if(!/^\.\/spil-[a-zA-Z0-9]+\.bin$/.test(media.file))throw Error('Pakke');
  const artKey=await crypto.subtle.deriveKey({name:'PBKDF2',hash:'SHA-256',salt:b64(media.salt),iterations:info.iterations},base,{name:'AES-GCM',length:256},false,['decrypt']);
  const pictures=await crypto.subtle.decrypt({name:'AES-GCM',iv:b64(media.iv)},artKey,await (await packet(media.file)).arrayBuffer());
  const stream=new Blob([all.subarray(4+n)]).stream().pipeThrough(new DecompressionStream('gzip'));
  const app=await new Response(stream).arrayBuffer();
  if(files.reduce((n,f)=>n+f.size,0)!==pictures.byteLength+app.byteLength)throw Error('Størrelse');
  return {files,all:new Uint8Array(await new Blob([pictures,app]).arrayBuffer())};
}
async function start({files,all}) {
  const url = {}, text = {};
  let at = 0;
  for (const f of files) { const part = all.subarray(at, at += f.size); if (/\.(css|html|js)$/.test(f.path)) text[f.path] = new TextDecoder().decode(part); else url[f.path] = URL.createObjectURL(new Blob([part], { type: f.type })); }
  globalThis.EFTERGLOED_ART = Object.fromEntries(Object.keys(url).filter((p) => p.startsWith('art/')).map((p) => [p.slice(4), url[p]]));
  const page = new DOMParser().parseFromString(text['index.html'], 'text/html');
  page.querySelectorAll('script').forEach((s) => s.remove());
  page.querySelectorAll('img').forEach((i) => { i.src = url[i.getAttribute('src').replace('./', '')]; });
  const style = document.createElement('style');
  style.textContent = Object.entries(text).filter(([p]) => p.endsWith('.css')).map(([, t]) => t.replace(/url\(["']?(?:\.\/)?([^"')]+)["']?\)/g, (m, f) => (url['assets/' + f] ? `url(${url['assets/' + f]})` : m))).join('\n');
  document.getElementById('lockstyle').remove(); document.head.append(style); document.title = page.title;
  document.body.replaceChildren(...page.body.childNodes);
  const js = Object.keys(text).find((p) => p.endsWith('.js'));
  await import(URL.createObjectURL(new Blob([text[js]], { type: 'text/javascript' })));
}
form.onsubmit = async (e) => {
  e.preventDefault(); button.disabled = true; say('Henter spillet. Det kan tage lidt tid ...');
  try {
    const all = await open(tidy(field.value));
    if (all) { field.value=''; return await start(all); }
    say('Koden passer ikke. Prøv igen.'); field.select();
  } catch (err) { console.error(err); say('Spillet kunne ikke hentes. Prøv igen om lidt.'); }
  button.disabled = false;
};
