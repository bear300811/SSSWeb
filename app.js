/* ══════════════════════════════════════════════
   1. 전역 상태 및 다중 작업 시스템
══════════════════════════════════════════════ */
let tasks = []
let SESSION = null
let collectedShares = []

function goTo(page) {
  document
    .querySelectorAll('.page')
    .forEach((p) => p.classList.remove('active'))
  const targetPage = document.getElementById(`page-${page}`)
  if (targetPage) targetPage.classList.add('active')

  if (page === 'landing') {
    const sysLabel = document.getElementById('sysLabel')
    const sysDot = document.getElementById('sysDot')
    if (sysLabel) sysLabel.innerText = '대기중'
    if (sysDot) sysDot.className = 'dot warn'
  }
}

function setTab(tabId) {
  if (tabId === 'session' && !SESSION) {
    alert('먼저 보안 작업을 생성하거나 선택해주세요.')
    openTaskModal()
    return
  }
  goTo('app')
  document.querySelectorAll('.tab').forEach((t) => t.classList.remove('active'))
  document
    .querySelectorAll('.tab-panel')
    .forEach((p) => p.classList.remove('active'))
  document.getElementById(`tab-${tabId}`).classList.add('active')
}

/* ══════════════════════════════════════════════
   2. 모달 및 작업(Task) 제어
══════════════════════════════════════════════ */
function openTaskModal() {
  renderTaskList()
  document.getElementById('taskModal').style.display = 'flex'
}

function closeTaskModal() {
  document.getElementById('taskModal').style.display = 'none'
}

function renderTaskList() {
  const listContainer = document.getElementById('modalTaskList')
  listContainer.innerHTML = ''

  if (tasks.length === 0) {
    listContainer.innerHTML =
      '<p style="color: #64748b; text-align: center; font-size: 13px; margin: 16px 0;">진행 중인 보안 작업이 없습니다.</p>'
    return
  }

  tasks.forEach((task) => {
    const item = document.createElement('div')
    item.className = 'task-item'
    item.onclick = () => selectTask(task.id)

    const info = document.createElement('div')
    info.innerHTML = `<strong style="color: #0f172a; font-size: 14px;">${task.name}</strong> 
                      <span style="font-size: 11px; color: #64748b; margin-left: 6px;">(N: ${task.totalShares}, T: ${task.threshold})</span>`

    const status = document.createElement('span')
    status.className = `task-status-badge ${task.locked ? 'status-locked' : 'status-unlocked'}`
    status.innerText = task.locked ? '🔒 잠김' : '🔓 해제됨'

    item.appendChild(info)
    item.appendChild(status)
    listContainer.appendChild(item)
  })
}

function createNewTask() {
  const nameInput = document.getElementById('newTaskName')
  const nInput = document.getElementById('modalTotalShares')
  const tInput = document.getElementById('modalThreshold')

  const name = nameInput.value.trim() || `보안 세션 #${tasks.length + 1}`
  const n = parseInt(nInput.value) || 3
  const t = parseInt(tInput.value) || 2

  if (t > n) {
    alert('해제 필요 인원(T)은 전체 팀원 수(N)보다 클 수 없습니다.')
    return
  }

  const newTask = {
    id: Date.now(),
    name: name,
    totalShares: n,
    threshold: t,
    locked: false,
    cipher: null,
    iv: null,
    currentKey: null,
    content: '',
    taskCollectedShares: [],
  }

  tasks.push(newTask)
  nameInput.value = ''
  selectTask(newTask.id)
}

function selectTask(taskId) {
  const selectedTask = tasks.find((t) => t.id === taskId)
  if (!selectedTask) return

  SESSION = selectedTask
  collectedShares = SESSION.taskCollectedShares

  if (document.getElementById('totalShares'))
    document.getElementById('totalShares').value = SESSION.totalShares
  if (document.getElementById('threshold'))
    document.getElementById('threshold').value = SESSION.threshold

  const lockOverlay = document.getElementById('lockOverlay')
  const workspaceContent = document.getElementById('workspaceContent')

  if (SESSION.locked) {
    if (lockOverlay) lockOverlay.style.display = 'flex'
    if (workspaceContent) workspaceContent.value = ''
  } else {
    if (lockOverlay) lockOverlay.style.display = 'none'
    if (workspaceContent) workspaceContent.value = SESSION.content || ''
  }

  const sysLabel = document.getElementById('sysLabel')
  const sysDot = document.getElementById('sysDot')
  if (sysLabel && sysDot) {
    sysLabel.innerText = `${SESSION.name} [${SESSION.locked ? '잠금' : '가동중'}]`
    sysDot.className = `dot ${SESSION.locked ? 'warn' : 'success'}`
  }

  const shareListContainer = document.getElementById('shareListContainer')
  if (shareListContainer) {
    shareListContainer.innerHTML = ''
    collectedShares.forEach((share) => {
      shareListContainer.innerHTML += `<div style="padding:10px; border-bottom:1px solid #e2e8f0;">제출된 조각: X = ${share.x}</div>`
    })
  }

  closeTaskModal()
  goTo('app')
}

/* ══════════════════════════════════════════════
   3. 암호학 엔진 (SSS & AES-256)
══════════════════════════════════════════════ */
const PRIME = 4294967311n

function modp(n) {
  let r = n % PRIME
  if (r < 0n) r += PRIME
  return r
}

function modPow(base, exp, mod) {
  let r = 1n
  base = modp(base)
  while (exp > 0n) {
    if (exp & 1n) r = modp(r * base)
    exp >>= 1n
    base = modp(base * base)
  }
  return r
}

function modInv(a) {
  return modPow(a, PRIME - 2n, PRIME)
}

function sssShareWord(secretWord, t, n) {
  const coeffs = [modp(BigInt(secretWord))]
  for (let i = 1; i < t; i++) {
    const arr = new Uint32Array(1)
    crypto.getRandomValues(arr)
    let c = BigInt(arr[0]) % PRIME
    if (c === 0n) c = 1n
    coeffs.push(c)
  }

  const shares = []
  for (let x = 1; x <= n; x++) {
    let y = 0n
    let xBig = BigInt(x)
    let xPow = 1n
    for (let i = 0; i < t; i++) {
      y = modp(y + coeffs[i] * xPow)
      xPow = modp(xPow * xBig)
    }
    shares.push({ x: x, y: y })
  }
  return shares
}

function sssRecover(shares) {
  let secret = 0n
  for (let i = 0; i < shares.length; i++) {
    let xi = BigInt(shares[i].x)
    let yi = BigInt(shares[i].y)
    let num = 1n
    let den = 1n
    for (let j = 0; j < shares.length; j++) {
      if (i === j) continue
      let xj = BigInt(shares[j].x)
      num = modp(num * (0n - xj))
      den = modp(den * (xi - xj))
    }
    let term = modp(yi * num * modInv(den))
    secret = modp(secret + term)
  }
  return secret
}

function bigintTo32Bytes(bg) {
  let hex = bg.toString(16).padStart(64, '0')
  let bytes = new Uint8Array(32)
  for (let i = 0; i < 32; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
  }
  return bytes
}

async function aesEncrypt(plainText, keyBytes) {
  const key = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'AES-GCM' },
    false,
    ['encrypt'],
  )
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const enc = new TextEncoder()
  const cipherText = await crypto.subtle.encrypt(
    { name: 'AES-GCM', iv: iv },
    key,
    enc.encode(plainText),
  )
  return { cipher: cipherText, iv: iv }
}

async function aesDecrypt(cipherText, iv, keyBytes) {
  const key = await crypto.subtle.importKey(
    'raw',
    keyBytes,
    { name: 'AES-GCM' },
    false,
    ['decrypt'],
  )
  const decrypted = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: iv },
    key,
    cipherText,
  )
  return new TextDecoder().decode(decrypted)
}

/* ══════════════════════════════════════════════
   4. 세션 제어 액션 (저장 및 잠금 해제)
══════════════════════════════════════════════ */
async function attemptUnlock() {
  if (!SESSION) return
  const input = document.getElementById('unlockShareInput').value.trim()
  if (!input) return

  const parts = input.replace(/[()]/g, '').split(',')
  if (parts.length !== 2) {
    alert('올바른 형식(X, Y)으로 입력해주세요. 예: 1, 12345')
    return
  }

  collectedShares.push({ x: parseInt(parts[0]), y: BigInt(parts[1].trim()) })
  document.getElementById('unlockShareInput').value = ''

  const tVal = SESSION.threshold
  const list = document.getElementById('shareListContainer')
  list.innerHTML += `<div style="padding:10px; border-bottom:1px solid #e2e8f0; font-family: monospace;">조각 제출됨: X = ${parts[0]}</div>`

  if (collectedShares.length >= tVal) {
    try {
      const recoveredKey = sssRecover(collectedShares)
      const plain = await aesDecrypt(
        SESSION.cipher,
        SESSION.iv,
        bigintTo32Bytes(recoveredKey),
      )

      SESSION.locked = false
      SESSION.currentKey = recoveredKey
      SESSION.content = plain

      document.getElementById('lockOverlay').style.display = 'none'
      document.getElementById('workspaceContent').value = plain

      const sysLabel = document.getElementById('sysLabel')
      const sysDot = document.getElementById('sysDot')
      sysLabel.innerText = `${SESSION.name} [가동중]`
      sysDot.className = `dot success`

      alert('세션이 성공적으로 복호화되어 잠금 해제되었습니다.')
    } catch (e) {
      alert('복호화 실패! 올바르지 않은 키 조각이거나 조합이 틀렸습니다.')
      SESSION.taskCollectedShares = []
      collectedShares = SESSION.taskCollectedShares
      list.innerHTML = ''
    }
  } else {
    alert(
      `조각이 추가되었습니다. (현재 ${collectedShares.length}개 / 필요 ${tVal}개)`,
    )
  }
}

async function reEncryptSession() {
  if (!SESSION || SESSION.locked) return
  const text = document.getElementById('workspaceContent').value
  if (!text.trim()) {
    alert('저장할 내용이 비어 있습니다.')
    return
  }

  // 32비트 임시 마스터 키 생성 (과제용 모듈 호환성)
  let masterKey = BigInt(crypto.getRandomValues(new Uint32Array(1))[0])

  try {
    const { cipher, iv } = await aesEncrypt(text, bigintTo32Bytes(masterKey))

    SESSION.cipher = cipher
    SESSION.iv = iv
    SESSION.locked = true
    SESSION.content = '' // 잠금 시 메모리에서 텍스트 소거

    // 샤미르 분산 알고리즘으로 키 쪼개기
    const shares = sssShareWord(
      masterKey,
      SESSION.threshold,
      SESSION.totalShares,
    )

    let shareText = shares.map((s) => `(${s.x}, ${s.y})`).join('\n')
    alert(
      `새로운 데이터 암호화가 완료되었습니다.\n\n팀원들에게 아래 키 조각을 나누어주세요:\n\n${shareText}`,
    )

    document.getElementById('lockOverlay').style.display = 'flex'
    document.getElementById('workspaceContent').value = ''

    SESSION.taskCollectedShares = []
    collectedShares = SESSION.taskCollectedShares
    document.getElementById('shareListContainer').innerHTML = ''

    const sysLabel = document.getElementById('sysLabel')
    const sysDot = document.getElementById('sysDot')
    sysLabel.innerText = `${SESSION.name} [잠금]`
    sysDot.className = `dot warn`
  } catch (error) {
    alert('암호화 중 오류가 발생했습니다.')
    console.error(error)
  }
}
