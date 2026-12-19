const get = id => document.getElementById(id)
const buttons = [...document.querySelectorAll('button')]

async function load() {
  const response = await fetch('results.json')
  const data = await response.json()
  const cases = ['X25519', 'X25519MLKEM768'].map(key => data.cases[key])
  const [a, b] = cases.map(rows => rows[0].origin)
  const client = hop => hop.offeredBytes[hop.selected]
  const rows = [
    ['Client share', client],
    ['ClientHello', hop => hop.clientHelloBytes],
    ['Server share', hop => hop.serverShareBytes],
    ['ServerHello', hop => hop.serverHelloBytes]
  ]
  for (const [label, measure] of rows) {
    const tr = document.querySelector('tbody').insertRow()
    const heading = document.createElement('th')
    heading.scope = 'row'
    heading.textContent = label
    tr.append(heading)
    for (const hop of [a, b]) tr.insertCell().textContent = measure(hop)
  }
  get('delta').textContent = `The client share grew by ${client(b)-client(a)} bytes. The full ClientHello grew by ${b.clientHelloBytes-a.clientHelloBytes} bytes. Other fields can change too.`
  get('versions').textContent = `Client · ${data.client} / Server · ${data.server}`
  function show(index) {
    const samples = cases[index]
    const {front, origin} = samples[0]
    buttons.forEach((el, i) => el.setAttribute('aria-pressed', i === index))
    document.querySelectorAll('tr').forEach(row => {
      for (const i of [1, 2]) row.cells[i].classList.toggle('active', i === index+1)
    })
    get('first').textContent = front.selected
    get('second').textContent = origin.selected
    get('back').classList.toggle('classic', !index)
    get('type').textContent = index ? 'Hybrid key agreement' : 'Classical key agreement'
    get('result').textContent = index
      ? 'Both hops negotiated hybrid groups. The proxy still decrypts the request.'
      : 'The first hop is hybrid. The origin connection uses X25519 alone.'
    get('proof').textContent = `${samples.length} matching runs · HTTP ${data.status} · “${data.payload.trim()}” · ${data.cipher}`
  }
  buttons.forEach((button, i) => button.onclick = () => show(i))
  show(0)
}
load().catch(() => { get('result').textContent = 'Could not load results.json. Serve docs over HTTP.' })
