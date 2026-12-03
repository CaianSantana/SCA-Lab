let authToken = null;

function authHeaders() {
  return {
    "Content-Type": "application/json",
    "Authorization": `Bearer ${authToken}`
  };
}

document.getElementById("login-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const username = document.getElementById("username").value;
  const password = document.getElementById("password").value;

  const res = await fetch("/api/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password })
  });

  if (!res.ok) {
    document.getElementById("login-error").textContent = "Login inválido.";
    return;
  }

  const data = await res.json();
  authToken = data.access_token;
  document.getElementById("user-badge").textContent = `Usuário: ${data.username} (ID ${data.user_id})`;
  document.getElementById("login-panel").style.display = "none";
  document.getElementById("app-panel").style.display = "block";
  loadNotes();
});

async function loadNotes(query = "") {
  const url = query ? `/api/notes?q=${encodeURIComponent(query)}` : "/api/notes";
  const res = await fetch(url, { headers: authHeaders() });
  const notes = await res.json();

  const tbody = document.getElementById("notes-tbody");
  tbody.innerHTML = "";

  notes.forEach((note) => {
    const tr = document.createElement("tr");

    const tdId = document.createElement("td");
    tdId.textContent = note.id;

    const tdTitle = document.createElement("td");
    tdTitle.textContent = note.title;

    const tdContent = document.createElement("td");
    tdContent.textContent = note.content;

    const tdStatus = document.createElement("td");
    // Uso inofensivo do Lodash 4.17.11: função capitalize não é afetada pela CVE-2019-10744
    tdStatus.textContent = _.capitalize(note.status);

    const tdActions = document.createElement("td");
    const editBtn = document.createElement("button");
    editBtn.className = "btn btn-xs btn-warning";
    editBtn.textContent = "Editar";
    editBtn.onclick = () => startEdit(note);

    const delBtn = document.createElement("button");
    delBtn.className = "btn btn-xs btn-danger";
    delBtn.style.marginLeft = "5px";
    delBtn.textContent = "Excluir";
    delBtn.onclick = () => deleteNote(note.id);

    tdActions.append(editBtn, delBtn);
    tr.append(tdId, tdTitle, tdContent, tdStatus, tdActions);
    tbody.appendChild(tr);
  });
}

function startEdit(note) {
  document.getElementById("note-id").value = note.id;
  document.getElementById("note-title").value = note.title;
  document.getElementById("note-content").value = note.content;
  document.getElementById("note-status").value = note.status;
  document.getElementById("form-title").textContent = `Editando Nota #${note.id}`;
  document.getElementById("cancel-edit").style.display = "inline-block";
}

function resetForm() {
  document.getElementById("note-form").reset();
  document.getElementById("note-id").value = "";
  document.getElementById("form-title").textContent = "Nova Nota";
  document.getElementById("cancel-edit").style.display = "none";
}

document.getElementById("cancel-edit").addEventListener("click", resetForm);

document.getElementById("note-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  const id = document.getElementById("note-id").value;
  const payload = {
    title: document.getElementById("note-title").value,
    content: document.getElementById("note-content").value,
    status: document.getElementById("note-status").value
  };

  const url = id ? `/api/notes/${id}` : "/api/notes";
  const method = id ? "PUT" : "POST";

  await fetch(url, {
    method,
    headers: authHeaders(),
    body: JSON.stringify(payload)
  });

  resetForm();
  loadNotes();
});

async function deleteNote(id) {
  await fetch(`/api/notes/${id}`, {
    method: "DELETE",
    headers: authHeaders()
  });
  loadNotes();
}

document.getElementById("search-btn").addEventListener("click", () => {
  loadNotes(document.getElementById("search-input").value);
});