// Can two pages on this machine open a plain WebRTC data channel?
// No project code. With Chromium's default (host addresses hidden behind
// mDNS names) and with that turned off as a control.
import { chromium } from 'playwright'

async function connect(args) {
  const browser = await chromium.launch({ args })
  const pages = []
  for (let i = 0; i < 2; i++) pages.push(await (await browser.newContext()).newPage())
  for (const p of pages)
    await p.evaluate(() => {
      globalThis.pc = new RTCPeerConnection()
      globalThis.gathered = () =>
        new Promise((r) => {
          if (pc.iceGatheringState === 'complete') r()
          pc.onicegatheringstatechange = () => pc.iceGatheringState === 'complete' && r()
          setTimeout(r, 5000)
        })
    })
  const offer = await pages[0].evaluate(async () => {
    globalThis.ch = pc.createDataChannel('x')
    await pc.setLocalDescription()
    await gathered()
    return pc.localDescription.toJSON()
  })
  const answer = await pages[1].evaluate(async (o) => {
    await pc.setRemoteDescription(o)
    await pc.setLocalDescription()
    await gathered()
    return pc.localDescription.toJSON()
  }, offer)
  const state = await pages[0].evaluate(async (a) => {
    await pc.setRemoteDescription(a)
    for (let i = 0; i < 150 && ch.readyState !== 'open'; i++) await new Promise((r) => setTimeout(r, 100))
    return `${ch.readyState}, ice ${pc.iceConnectionState}`
  }, answer)
  const lines = offer.sdp.split('\r\n').filter((l) => l.startsWith('a=candidate:'))
  const names = lines.filter((l) => l.includes('.local')).length
  await browser.close()
  return `${state}; ${lines.length} candidates, ${names} with a .local name`
}

console.log('RESULT', process.platform, process.version)
for (let i = 0; i < 2; i++) {
  console.log('RESULT default:', await connect([]))
  console.log('RESULT mDNS names off:', await connect(['--disable-features=WebRtcHideLocalIpsWithMdns']))
}
