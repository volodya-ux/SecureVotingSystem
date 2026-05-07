document.addEventListener('DOMContentLoaded', () => {
    const votingSelect     = document.getElementById('voting-select');
    const step2            = document.getElementById('step-2-container');
    const idSearchInput    = document.getElementById('id-search');
    const searchBtn        = document.getElementById('search-btn');
    const searchResults    = document.getElementById('search-results');
    const addedVotersList  = document.getElementById('added-voters-list');
    const noVotersMessage  = document.getElementById('no-voters-message');
    const submitBtn        = document.getElementById('submit-btn');
    const csrfToken        = document.querySelector('meta[name="csrf-token"]').content;
  
    let selectedVoters = new Set();
    let selectedVotingId = null;
  
    // 1) Показати Крок 2 після вибору голосування
    votingSelect.addEventListener('change', () => {
      selectedVotingId = votingSelect.value;
      if (selectedVotingId) {
        step2.classList.remove('d-none');
        resetSearch();
      } else {
        step2.classList.add('d-none');
      }
    });
  
    // 2) Функція для скидання області пошуку
    function resetSearch() {
      idSearchInput.value = '';
      searchResults.innerHTML = '';
      selectedVoters.clear();
      addedVotersList.innerHTML = '';
      noVotersMessage.classList.remove('d-none');
      submitBtn.classList.add('d-none');
    }
  
    // 3) Пошук виборця
    searchBtn.addEventListener('click', async () => {
      const rawId = idSearchInput.value.trim();
      if (!rawId) return;
  
      searchResults.innerHTML = '';  // очистити попередні
  
      try {
        const resp = await fetch('/search_voter', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-CSRFToken': csrfToken
          },
          body: JSON.stringify({ id_card_number: rawId })
        });
  
        const container = document.createElement('div');
  
        if (resp.ok) {
          const user = await resp.json();
          // картка з користувачем
          const card = document.createElement('div');
          card.className = 'card';
          const body = document.createElement('div');
          body.className = 'card-body d-flex justify-content-between align-items-center';
  
          // Інформація
          const info = document.createElement('div');
          info.innerHTML = `
            <i class="bi bi-person-circle me-2"></i>
            <span>${user.email}</span>`;
          body.appendChild(info);
  
          // Кнопка Додати
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'btn btn-sm btn-primary';
          btn.textContent = 'Додати виборця';
          btn.addEventListener('click', () => addVoter(user));
          body.appendChild(btn);
  
          card.appendChild(body);
          container.appendChild(card);
  
        } else {
          // помилка (404 або 400)
          const err = await resp.json();
          const alert = document.createElement('div');
          alert.className = 'alert alert-warning';
          alert.textContent = err.error || 'Виборець не знайдений';
          container.appendChild(alert);
        }
  
        searchResults.appendChild(container);
  
      } catch (e) {
        const alert = document.createElement('div');
        alert.className = 'alert alert-danger';
        alert.textContent = 'Помилка під час запиту';
        searchResults.appendChild(alert);
      }
    });
  
    // 4) Додати виборця в список
    function addVoter(user) {
      if (selectedVoters.has(user.id)) return;
      selectedVoters.add(user.id);
      noVotersMessage.classList.add('d-none');
      submitBtn.classList.remove('d-none');
  
      const item = document.createElement('div');
      item.className = 'd-flex justify-content-between align-items-center mb-2';
      item.dataset.voterId = user.id;
  
      const txt = document.createElement('span');
      txt.textContent = `${user.email} (ID: ${user.id})`;
      item.appendChild(txt);
  
      const rm = document.createElement('button');
      rm.type = 'button';
      rm.className = 'btn btn-sm btn-danger';
      rm.innerHTML = '<i class="bi bi-x"></i>';
      rm.addEventListener('click', () => {
        selectedVoters.delete(user.id);
        item.remove();
        if (selectedVoters.size === 0) {
          noVotersMessage.classList.remove('d-none');
          submitBtn.classList.add('d-none');
        }
      });
      item.appendChild(rm);
  
      addedVotersList.appendChild(item);
    }
  
    // 5) Надіслати кінцевий список на сервер
    submitBtn.addEventListener('click', async () => {
      if (!selectedVotingId || selectedVoters.size === 0) return;
  
      try {
        const resp = await fetch('/add_voters', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-CSRFToken': csrfToken
          },
          body: JSON.stringify({
            voting_id: selectedVotingId,
            voters: Array.from(selectedVoters)
          })
        });
  
        const msg = await resp.json();
        const container = document.querySelector('.container');
  
        const alert = document.createElement('div');
        alert.className = `alert alert-${resp.ok ? 'success' : 'warning'} alert-dismissible fade show`;
        alert.innerHTML = `
          ${resp.ok ? msg.message : msg.error}
          <button type="button" class="btn-close" data-bs-dismiss="alert"></button>`;
        container.prepend(alert);
  
        if (resp.ok) resetSearch();
  
      } catch (e) {
        const alert = document.createElement('div');
        alert.className = 'alert alert-danger alert-dismissible fade show';
        alert.innerHTML = `
          Системна помилка
          <button type="button" class="btn-close" data-bs-dismiss="alert"></button>`;
        document.querySelector('.container').prepend(alert);
      }
    });
  
  });
  