// dashboard/static/script.js
// Small, dependency-free JavaScript for the dashboard.

document.addEventListener("DOMContentLoaded", function () {
  setupFileInput();
  setupFilters();
  setupConfirmForms();
});


// Show the names of the selected files under the file picker.
function setupFileInput() {
  const input = document.getElementById("file-input");
  const label = document.getElementById("file-names");
  if (!input || !label) {
    return;
  }

  input.addEventListener("change", function () {
    if (input.files.length === 0) {
      label.textContent = "";
      return;
    }
    const names = [];
    for (let i = 0; i < input.files.length; i++) {
      names.push(input.files[i].name);
    }
    label.textContent = names.join(", ");     // textContent = plain text, never HTML
  });
}


// Filter the findings table by severity and by search text.
function setupFilters() {
  const rows = document.querySelectorAll("tr.finding");
  if (rows.length === 0) {
    return;                                   // no results on this page
  }

  const searchBox = document.getElementById("search-box");
  const buttons = document.querySelectorAll(".filter-btn");
  const countLabel = document.getElementById("visible-count");
  const emptyMessage = document.getElementById("no-match");

  let activeSeverity = "all";

  function applyFilters() {
    const query = searchBox.value.trim().toLowerCase();
    let visible = 0;

    rows.forEach(function (row) {
      const matchesSeverity = (activeSeverity === "all") ||
                              (row.dataset.severity === activeSeverity);
      const matchesSearch = (query === "") ||
                            (row.textContent.toLowerCase().indexOf(query) !== -1);
      const show = matchesSeverity && matchesSearch;

      row.hidden = !show;
      if (show) {
        visible++;
      }
    });

    countLabel.textContent = "Showing " + visible + " of " + rows.length + " findings";
    emptyMessage.hidden = (visible !== 0);
  }

  buttons.forEach(function (button) {
    button.addEventListener("click", function () {
      activeSeverity = button.dataset.severity;
      buttons.forEach(function (other) {
        other.classList.remove("active");
      });
      button.classList.add("active");
      applyFilters();
    });
  });

  searchBox.addEventListener("input", applyFilters);
  applyFilters();
}


// Ask "Are you sure?" before submitting forms that have a data-confirm message.
function setupConfirmForms() {
  const forms = document.querySelectorAll("form[data-confirm]");
  forms.forEach(function (form) {
    form.addEventListener("submit", function (event) {
      if (!window.confirm(form.dataset.confirm)) {
        event.preventDefault();               // cancel the submission
      }
    });
  });
}

;{ // THEME SWITCH
  const toggle = document.createElement("button");
  toggle.type = "button";
  toggle.className = "theme-toggle";
  const setTheme = theme => {
    document.documentElement.dataset.theme = theme;
    toggle.textContent = theme === "dark" ? "Light mode" : "Dark mode";
    try { localStorage.setItem("theme", theme); } catch (error) {}
  };
  let saved = "dark";
  try { saved = localStorage.getItem("theme") || "dark"; } catch (error) {}
  setTheme(saved);
  toggle.onclick = () => setTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark");
  document.body.append(toggle);
}
