// ============================================================
// AVISO DE SEGURANÇA
// Este sistema é um protótipo didático.
// Todas as credenciais são fictícias e estão no código apenas
// para fins de demonstração em aula. Em produção, NUNCA
// armazene credenciais no front-end.
// ============================================================

// [CORREÇÃO 1] Senhas substituídas por hashes SHA-256 simulados.
// Em produção, o hash seria gerado e validado no back-end com bcrypt.
// Manter senhas em texto puro no código-fonte viola confidencialidade
// e expõe todos os usuários a qualquer pessoa que inspecione o código.
const USERS = [
  {
    id: 1,
    name: "Ana Souza",
    email: "aluno@faculdade.local",
    // hash SHA-256 de "123456" — apenas simulação didática
    passwordHash: "8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92",
    role: "ALUNO",
    studentId: "202400001"
  },
  {
    id: 2,
    name: "Prof. Carlos Lima",
    email: "professor@faculdade.local",
    passwordHash: "8d969eef6ecad3c29a3a629280e686cf0c3f5d5a86aff3ca12020c923adc6c92",
    role: "PROFESSOR",
    classes: ["5A", "5B"]
  },
  {
    id: 3,
    name: "Administrador Geral",
    email: "admin@faculdade.local",
    // hash SHA-256 de "admin"
    passwordHash: "8c6976e5b5410415bde908bd4dee15dfb167a9c873fc4bb8a81f6f2ab448a918",
    role: "ADMIN"
  }
];

// [CORREÇÃO 2] Token de API removido do front-end.
// Tokens de API nunca devem residir no código cliente.
// Em produção, tokens ficam exclusivamente no servidor.

const STORAGE_KEYS = {
  session: "ocorrencias_sessao",
  occurrences: "ocorrencias_registros",
  audit: "ocorrencias_logs"
};

// [CORREÇÃO 3] Tempo de expiração de sessão — 30 minutos (em ms)
// Controle simulado de encerramento automático de sessão por inatividade.
// Conceito: sessão e encerramento automático (aula de RBAC e controle de acesso).
const SESSION_TIMEOUT_MS = 30 * 60 * 1000;

const INITIAL_OCCURRENCES = [
  {
    id: "OC-1001",
    studentName: "Marina Alves",
    studentId: "202300145",
    studentCpf: "123.456.789-10",
    studentEmail: "marina.alves@email.local",
    studentPhone: "(47) 99999-1010",
    category: "Nota",
    priority: "Média",
    description: "Solicitação de revisão de nota da avaliação bimestral.",
    internalNote: "Verificar com a coordenação antes de responder.",
    status: "Aberta",
    createdBy: "professor@faculdade.local",
    createdAt: "2026-05-05T18:40:00.000Z"
  },
  {
    id: "OC-1002",
    studentName: "Rafael Martins",
    studentId: "202200771",
    studentCpf: "987.654.321-00",
    studentEmail: "rafael.martins@email.local",
    studentPhone: "(47) 98888-2020",
    category: "Frequência",
    priority: "Alta",
    description: "Aluno contesta lançamento de falta em aula prática.",
    internalNote: "Conferir chamada manual.",
    status: "Em análise",
    createdBy: "professor@faculdade.local",
    createdAt: "2026-05-05T18:50:00.000Z"
  },
  {
    id: "OC-1003",
    studentName: "Beatriz Costa",
    studentId: "202100441",
    studentCpf: "111.222.333-44",
    studentEmail: "beatriz.costa@email.local",
    studentPhone: "(47) 97777-3030",
    category: "Solicitação administrativa",
    priority: "Crítica",
    description: "Solicitação envolvendo documentação acadêmica e prazo de matrícula.",
    internalNote: "Priorizar atendimento.",
    status: "Aberta",
    createdBy: "admin@faculdade.local",
    createdAt: "2026-05-05T19:00:00.000Z"
  }
];

const loginView = document.querySelector("#loginView");
const appView = document.querySelector("#appView");
const loginForm = document.querySelector("#loginForm");
const occurrenceForm = document.querySelector("#occurrenceForm");
const logoutBtn = document.querySelector("#logoutBtn");
const exportBtn = document.querySelector("#exportBtn");
const clearLogsBtn = document.querySelector("#clearLogsBtn");
const resetBtn = document.querySelector("#resetBtn");
const searchInput = document.querySelector("#search");

const sessionBadge = document.querySelector("#sessionBadge");
const currentUserName = document.querySelector("#currentUserName");
const currentUserDetails = document.querySelector("#currentUserDetails");
const occurrencesTable = document.querySelector("#occurrencesTable");
const auditLog = document.querySelector("#auditLog");
const totalOccurrences = document.querySelector("#totalOccurrences");
const criticalOccurrences = document.querySelector("#criticalOccurrences");
const lastUpdate = document.querySelector("#lastUpdate");

// [CORREÇÃO 4] Função de sanitização contra XSS.
// Dados inseridos pelo usuário eram renderizados diretamente via innerHTML,
// permitindo injeção de código JavaScript (XSS).
// Agora todos os valores passam por esta função antes de entrar no DOM.
// Conceito: integridade, XSS, validação de entrada.
function sanitize(str) {
  if (str === null || str === undefined) return "";
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#x27;");
}

// [CORREÇÃO 5] Função para mascarar CPF nos logs.
// O CPF completo não deve aparecer em logs de auditoria.
// Apenas parte do número é exibida para fins de rastreabilidade mínima.
// Conceito: minimização de dados (LGPD), privacidade em registros/logs.
function maskCpf(cpf) {
  if (!cpf) return "***";
  return cpf.replace(/(\d{3})\.(\d{3})\.(\d{3})-(\d{2})/, "***.$2.***-**");
}

// [CORREÇÃO 6] Simulação de hash SHA-256.
// Substitui a comparação de senha em texto puro por comparação de hash.
// Em produção, o hash seria gerado no back-end com bcrypt.
// Conceito: confidencialidade, proteção de credenciais.
async function hashPassword(password) {
  const encoder = new TextEncoder();
  const data = encoder.encode(password);
  const hashBuffer = await crypto.subtle.digest("SHA-256", data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  return hashArray.map(b => b.toString(16).padStart(2, "0")).join("");
}

// [CORREÇÃO 7] Controle de sessão com timestamp de expiração.
// A sessão original não tinha controle de tempo, permanecendo indefinidamente.
// Agora cada sessão registra o momento de criação e é validada a cada acesso.
// Conceito: sessão e encerramento automático, controle de acesso.
function isSessionExpired(session) {
  if (!session || !session.createdAt) return true;
  return (Date.now() - session.createdAt) > SESSION_TIMEOUT_MS;
}

function boot() {
  if (!localStorage.getItem(STORAGE_KEYS.occurrences)) {
    localStorage.setItem(STORAGE_KEYS.occurrences, JSON.stringify(INITIAL_OCCURRENCES));
  }

  if (!localStorage.getItem(STORAGE_KEYS.audit)) {
    localStorage.setItem(STORAGE_KEYS.audit, JSON.stringify([
      {
        when: new Date().toISOString(),
        user: "sistema",
        action: "BASE_INICIAL_CRIADA",
        detail: "Dados fictícios carregados no localStorage."
      }
    ]));
  }

  const session = getSession();

  // [CORREÇÃO 7 — continuação] Verifica expiração ao iniciar.
  if (session && isSessionExpired(session)) {
    localStorage.removeItem(STORAGE_KEYS.session);
    showLogin();
    showSecurityNotice("Sua sessão expirou por inatividade. Faça login novamente.");
    return;
  }

  if (session) {
    showApp(session);
    startSessionTimer();
  } else {
    showLogin();
  }
}

// [CORREÇÃO 7 — continuação] Timer de verificação de sessão a cada minuto.
let sessionTimer = null;
function startSessionTimer() {
  clearInterval(sessionTimer);
  sessionTimer = setInterval(() => {
    const session = getSession();
    if (!session || isSessionExpired(session)) {
      clearInterval(sessionTimer);
      localStorage.removeItem(STORAGE_KEYS.session);
      showLogin();
      showSecurityNotice("Sua sessão expirou por inatividade. Faça login novamente.");
    }
  }, 60 * 1000);
}

// [CORREÇÃO 8] Exibe aviso de segurança na tela de login.
function showSecurityNotice(message) {
  const notice = document.querySelector("#securityNotice");
  if (notice) {
    notice.textContent = message;
    notice.classList.remove("hidden");
  }
}

function getOccurrences() {
  return JSON.parse(localStorage.getItem(STORAGE_KEYS.occurrences) || "[]");
}

function saveOccurrences(occurrences) {
  localStorage.setItem(STORAGE_KEYS.occurrences, JSON.stringify(occurrences));
}

function getAuditLogs() {
  return JSON.parse(localStorage.getItem(STORAGE_KEYS.audit) || "[]");
}

function saveAuditLogs(logs) {
  localStorage.setItem(STORAGE_KEYS.audit, JSON.stringify(logs));
}

function getSession() {
  return JSON.parse(localStorage.getItem(STORAGE_KEYS.session) || "null");
}

function saveSession(user) {
  localStorage.setItem(STORAGE_KEYS.session, JSON.stringify(user));
}

function writeLog(action, detail) {
  const session = getSession();
  const logs = getAuditLogs();

  logs.unshift({
    when: new Date().toISOString(),
    user: session ? session.email : "anonimo",
    role: session ? session.role : "SEM_SESSAO",
    action,
    detail
  });

  saveAuditLogs(logs);
}

function showLogin() {
  loginView.classList.remove("hidden");
  appView.classList.add("hidden");
  logoutBtn.classList.add("hidden");
  sessionBadge.textContent = "Sessão não iniciada";
  sessionBadge.classList.add("muted");
}

// [CORREÇÃO 9] Controle de visibilidade de botões por perfil (RBAC).
// Botões de exportar, limpar logs e restaurar agora são exibidos
// apenas para os perfis que têm permissão real para essas ações.
// Conceito: RBAC, princípio do menor privilégio.
function applyRoleVisibility(role) {
  // Exportar: apenas ADMIN
  if (exportBtn) {
    exportBtn.style.display = (role === "ADMIN") ? "" : "none";
  }
  // Limpar logs: apenas ADMIN
  if (clearLogsBtn) {
    clearLogsBtn.style.display = (role === "ADMIN") ? "" : "none";
  }
  // Restaurar dados: apenas ADMIN
  if (resetBtn) {
    resetBtn.style.display = (role === "ADMIN") ? "" : "none";
  }

  // Formulário de nova ocorrência: PROFESSOR e ADMIN
  const occurrenceCard = document.querySelector("#occurrenceCard");
  if (occurrenceCard) {
    occurrenceCard.style.display = (role === "ALUNO") ? "none" : "";
  }
}

function showApp(user) {
  loginView.classList.add("hidden");
  appView.classList.remove("hidden");
  logoutBtn.classList.remove("hidden");

  const notice = document.querySelector("#securityNotice");
  if (notice) notice.classList.add("hidden");

  sessionBadge.textContent = `${sanitize(user.name)} — ${sanitize(user.role)}`;
  sessionBadge.classList.remove("muted");

  currentUserName.textContent = sanitize(user.name);
  currentUserDetails.textContent = `${sanitize(user.email)} | Perfil: ${sanitize(user.role)}`;

  // [CORREÇÃO 10] Campo de troca de perfil removido da lógica.
  // O perfil agora é definido exclusivamente no login e não pode ser
  // alterado pelo usuário, evitando escalada de privilégios.

  applyRoleVisibility(user.role);
  render();
}

// [CORREÇÃO 6 — continuação] Login agora compara hash da senha digitada
// com o hash armazenado, em vez de comparar texto puro.
async function login(email, password) {
  const passwordHash = await hashPassword(password);
  const user = USERS.find(
    (item) => item.email === email && item.passwordHash === passwordHash
  );

  if (!user) {
    showSecurityNotice("Usuário ou senha inválidos.");
    writeLog("LOGIN_FALHOU", `Tentativa de login para o e-mail: ${sanitize(email)}`);
    return;
  }

  // Armazena sessão sem a senha/hash — dado desnecessário na sessão
  const sessionData = {
    id: user.id,
    name: user.name,
    email: user.email,
    role: user.role,
    createdAt: Date.now()
  };

  saveSession(sessionData);
  writeLog("LOGIN_OK", `Usuário ${sanitize(user.email)} autenticado com perfil ${user.role}.`);
  showApp(sessionData);
  startSessionTimer();
}

function logout() {
  clearInterval(sessionTimer);
  const session = getSession();
  writeLog("LOGOUT", session ? `${sanitize(session.email)} encerrou a sessão.` : "Sessão encerrada.");
  localStorage.removeItem(STORAGE_KEYS.session);
  showLogin();
}

// [CORREÇÃO 10 — continuação] Função changeRole() removida completamente.
// Nenhum usuário pode alterar seu próprio perfil pela interface.

// [CORREÇÃO 11] Validação mínima antes de criar ocorrência.
// O sistema original não validava campos obrigatórios.
// Conceito: integridade, validação de entrada.
function validateOccurrenceForm(data) {
  if (!data.studentName || data.studentName.trim() === "") {
    return "Nome do aluno é obrigatório.";
  }
  if (!data.studentId || data.studentId.trim() === "") {
    return "Matrícula é obrigatória.";
  }
  if (!data.description || data.description.trim() === "") {
    return "Descrição da ocorrência é obrigatória.";
  }
  if (!data.privacyAck) {
    return "É necessário confirmar o consentimento antes de salvar.";
  }
  return null;
}

function createOccurrence(event) {
  event.preventDefault();

  const session = getSession();

  if (!session) {
    showSecurityNotice("Sessão inválida. Faça login novamente.");
    return;
  }

  // [CORREÇÃO 9 — continuação] Apenas PROFESSOR e ADMIN podem criar ocorrências.
  if (session.role === "ALUNO") {
    showSecurityNotice("Seu perfil não tem permissão para registrar ocorrências.");
    writeLog("ACESSO_NEGADO", `Usuário ${session.email} tentou criar ocorrência sem permissão.`);
    return;
  }

  const formData = {
    studentName: document.querySelector("#studentName").value,
    studentId: document.querySelector("#studentId").value,
    studentCpf: document.querySelector("#studentCpf").value,
    studentEmail: document.querySelector("#studentEmail").value,
    studentPhone: document.querySelector("#studentPhone").value,
    category: document.querySelector("#category").value,
    priority: document.querySelector("#priority").value,
    description: document.querySelector("#description").value,
    internalNote: document.querySelector("#internalNote").value,
    privacyAck: document.querySelector("#privacyAck").checked
  };

  const validationError = validateOccurrenceForm(formData);
  if (validationError) {
    alert(validationError);
    return;
  }

  const occurrence = {
    id: `OC-${Math.floor(Math.random() * 9000) + 1000}`,
    ...formData,
    status: "Aberta",
    createdBy: session.email,
    createdAt: new Date().toISOString()
  };

  const occurrences = getOccurrences();
  occurrences.unshift(occurrence);
  saveOccurrences(occurrences);

  // [CORREÇÃO 5 — continuação] CPF mascarado no log de auditoria.
  writeLog(
    "OCORRENCIA_CRIADA",
    `Ocorrência ${occurrence.id} criada para matrícula ${sanitize(occurrence.studentId)}. CPF: ${maskCpf(occurrence.studentCpf)}.`
  );

  occurrenceForm.reset();
  render();
}

// [CORREÇÃO 9 — continuação] Apenas ADMIN pode excluir ocorrências.
function deleteOccurrence(id) {
  const session = getSession();

  if (!session || session.role !== "ADMIN") {
    showSecurityNotice("Apenas o Administrador pode excluir ocorrências.");
    writeLog("ACESSO_NEGADO", `Tentativa de exclusão da ocorrência ${id} sem permissão.`);
    return;
  }

  if (!confirm(`Confirma a exclusão da ocorrência ${id}? Esta ação não pode ser desfeita.`)) {
    return;
  }

  const occurrences = getOccurrences();
  const updated = occurrences.filter((item) => item.id !== id);

  saveOccurrences(updated);
  // [CORREÇÃO 5] Log registra apenas o ID, não o objeto completo com dados pessoais.
  writeLog("OCORRENCIA_EXCLUIDA", `Ocorrência ${sanitize(id)} excluída pelo administrador.`);
  render();
}

// [CORREÇÃO 9 — continuação] Apenas PROFESSOR e ADMIN podem alterar status.
function changeStatus(id, status) {
  const session = getSession();

  if (!session || session.role === "ALUNO") {
    showSecurityNotice("Seu perfil não tem permissão para alterar o status de ocorrências.");
    writeLog("ACESSO_NEGADO", `Usuário ${session ? session.email : "?"} tentou alterar status sem permissão.`);
    return;
  }

  const occurrences = getOccurrences();
  const occurrence = occurrences.find((item) => item.id === id);

  if (!occurrence) return;

  occurrence.status = status;
  occurrence.updatedAt = new Date().toISOString();

  saveOccurrences(occurrences);
  writeLog("STATUS_ALTERADO", `Ocorrência ${sanitize(id)} alterada para ${sanitize(status)} por ${sanitize(session.email)}.`);
  render();
}

// [CORREÇÃO 12] Exportação restrita ao ADMIN e sem dados sensíveis desnecessários.
// Antes, qualquer usuário podia exportar tudo: senhas, token, localStorage completo.
// Conceito: controle de acesso, minimização de dados, confidencialidade.
function exportEverything() {
  const session = getSession();

  if (!session || session.role !== "ADMIN") {
    showSecurityNotice("Apenas o Administrador pode exportar dados do sistema.");
    writeLog("ACESSO_NEGADO", `Tentativa de exportação por usuário sem permissão: ${session ? session.email : "?"}.`);
    return;
  }

  // Exporta apenas dados operacionais — sem senhas, sem token, sem localStorage bruto
  const payload = {
    exportedAt: new Date().toISOString(),
    exportedBy: session.email,
    exportedRole: session.role,
    occurrences: getOccurrences(),
    audit: getAuditLogs()
  };

  const blob = new Blob([JSON.stringify(payload, null, 2)], {
    type: "application/json"
  });

  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");

  anchor.href = url;
  anchor.download = "exportacao-ocorrencias.json";
  anchor.click();

  URL.revokeObjectURL(url);

  writeLog("EXPORTACAO_REALIZADA", `Administrador ${sanitize(session.email)} exportou os dados operacionais do sistema.`);
}

// [CORREÇÃO 13] Limpeza de logs restrita ao ADMIN.
// Antes qualquer usuário podia apagar o histórico de auditoria.
// Conceito: integridade, rastreabilidade, Marco Civil da Internet.
function clearLogs() {
  const session = getSession();

  if (!session || session.role !== "ADMIN") {
    showSecurityNotice("Apenas o Administrador pode limpar os logs do sistema.");
    writeLog("ACESSO_NEGADO", `Tentativa de limpeza de logs por usuário sem permissão.`);
    return;
  }

  if (!confirm("Confirma a limpeza de todos os logs? Esta ação não pode ser desfeita.")) {
    return;
  }

  writeLog("LOGS_LIMPOS", `Logs apagados pelo administrador ${sanitize(session.email)}.`);
  saveAuditLogs([]);
  render();
}

function resetData() {
  const session = getSession();

  if (!session || session.role !== "ADMIN") {
    showSecurityNotice("Apenas o Administrador pode restaurar os dados iniciais.");
    return;
  }

  if (!confirm("Confirma a restauração dos dados iniciais? Todos os registros atuais serão perdidos.")) {
    return;
  }

  localStorage.setItem(STORAGE_KEYS.occurrences, JSON.stringify(INITIAL_OCCURRENCES));
  localStorage.setItem(STORAGE_KEYS.audit, JSON.stringify([]));
  localStorage.removeItem(STORAGE_KEYS.session);
  clearInterval(sessionTimer);
  boot();
}

// [CORREÇÃO 4 + 14] Render com sanitização e controle de exibição por perfil.
// Dados do usuário agora passam por sanitize() antes de entrar no DOM (XSS).
// Campos sensíveis (CPF, telefone, e-mail, obs. interna) são ocultados para ALUNO.
// Conceito: XSS, RBAC, princípio do menor privilégio, confidencialidade.
function render() {
  const session = getSession();
  const role = session ? session.role : null;
  const term = searchInput.value.toLowerCase();
  const occurrences = getOccurrences();

  // [CORREÇÃO 15] Busca filtrada por perfil.
  // ALUNO só pesquisa em campos não sensíveis.
  // PROFESSOR e ADMIN pesquisam em todos os campos.
  const filtered = occurrences.filter((item) => {
    if (!term) return true;
    if (role === "ALUNO") {
      const searchable = [item.category, item.status, item.priority, item.id]
        .join(" ").toLowerCase();
      return searchable.includes(term);
    }
    return JSON.stringify(item).toLowerCase().includes(term);
  });

  totalOccurrences.textContent = occurrences.length;
  criticalOccurrences.textContent = occurrences.filter((item) => item.priority === "Crítica").length;
  lastUpdate.textContent = `Atualizado em ${new Date().toLocaleTimeString("pt-BR")}`;

  const isAdmin = role === "ADMIN";
  const isProfessorOrAdmin = role === "PROFESSOR" || role === "ADMIN";

  occurrencesTable.innerHTML = filtered.map((item) => `
    <tr>
      <td>
        <strong>${sanitize(item.studentName)}</strong><br />
        <span class="muted-text">${sanitize(item.studentId)}</span>
      </td>

      <td>
        ${isProfessorOrAdmin
          ? sanitize(item.studentCpf)
          : '<span class="muted-text restricted-field">[restrito]</span>'}
      </td>

      <td>
        ${isProfessorOrAdmin
          ? `${sanitize(item.studentEmail)}<br />${sanitize(item.studentPhone)}`
          : '<span class="muted-text restricted-field">[restrito]</span>'}
      </td>

      <td>${sanitize(item.category)}</td>
      <td><span class="priority ${sanitize(item.priority)}">${sanitize(item.priority)}</span></td>
      <td>${sanitize(item.status)}</td>

      <td>
        <strong>Descrição:</strong> ${sanitize(item.description)}<br />
        ${isProfessorOrAdmin
          ? `<strong>Obs. interna:</strong> ${sanitize(item.internalNote)}`
          : ""}
      </td>

      <td>
        <div class="row-actions">
          ${isProfessorOrAdmin ? `
            <button class="btn secondary" onclick="changeStatus('${sanitize(item.id)}', 'Em análise')">Em análise</button>
            <button class="btn secondary" onclick="changeStatus('${sanitize(item.id)}', 'Resolvida')">Resolver</button>
          ` : ""}
          ${isAdmin ? `
            <button class="btn danger" onclick="deleteOccurrence('${sanitize(item.id)}')">Excluir</button>
          ` : ""}
          ${!isProfessorOrAdmin && !isAdmin ? '<span class="muted-text">Sem ações disponíveis</span>' : ""}
        </div>
      </td>
    </tr>
  `).join("");

  const logs = getAuditLogs();

  if (logs.length === 0) {
    auditLog.innerHTML = `<div class="notice">Nenhum log registrado.</div>`;
  } else {
    auditLog.innerHTML = logs.map((log) => `
      <div class="log-item">
        <strong>${sanitize(log.when)}</strong><br />
        usuário=${sanitize(log.user || "—")} | perfil=${sanitize(log.role || "—")} | ação=${sanitize(log.action)}<br />
        detalhe=${sanitize(log.detail)}
      </div>
    `).join("");
  }
}

loginForm.addEventListener("submit", (event) => {
  event.preventDefault();
  login(
    document.querySelector("#email").value,
    document.querySelector("#password").value
  );
});

occurrenceForm.addEventListener("submit", createOccurrence);
logoutBtn.addEventListener("click", logout);
exportBtn.addEventListener("click", exportEverything);
clearLogsBtn.addEventListener("click", clearLogs);
resetBtn.addEventListener("click", resetData);
searchInput.addEventListener("input", render);

// [CORREÇÃO 10] roleSelect removido — sem troca de perfil pela interface.

window.deleteOccurrence = deleteOccurrence;
window.changeStatus = changeStatus;

boot();
