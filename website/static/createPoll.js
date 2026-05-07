document.addEventListener("DOMContentLoaded", () => {
    const candidatesList   = document.getElementById("candidatesList");
    const addButton        = document.getElementById("addCandidateButton");
    const noCandidatesText = document.getElementById("noCandidatesText");
    
    // Стартовий індекс — уже існуючі <li>
    let candidateIndex = candidatesList.children.length;
  
    function updateNoCandidatesText() {
      noCandidatesText.style.display =
        candidatesList.children.length === 0 ? "block" : "none";
    }
    updateNoCandidatesText();
  
    // Універсальний навішувач для кнопок “Видалити”
    function attachRemove(btn) {
      btn.addEventListener("click", () => {
        btn.closest("li").remove();
        updateNoCandidatesText();
      });
    }
  
    // Навішуємо на кнопки, що вже є у DOM після рендеру
    document
      .querySelectorAll("#candidatesList .removeCandidate")
      .forEach(attachRemove);
  
    addButton.addEventListener("click", () => {
      const li = document.createElement("li");
      li.className = "list-group-item d-flex justify-content-between align-items-start";
      li.innerHTML = `
        <div class="w-100">
          <input
            type="text"
            name="candidates-${candidateIndex}-name"
            class="form-control"
            placeholder="Ім'я кандидата"
            required
          >
          <input
            type="text"
            name="candidates-${candidateIndex}-party"
            class="form-control mt-2"
            placeholder="Партія"
            required
          >
        </div>
        <button type="button" class="btn btn-danger btn-sm removeCandidate ms-2">
          Видалити
        </button>
      `;
      candidatesList.append(li);
  
      // Навішуємо обробник на нову кнопку
      attachRemove(li.querySelector(".removeCandidate"));
  
      candidateIndex++;
      updateNoCandidatesText();
    });
  });
  