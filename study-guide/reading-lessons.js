(function () {
  "use strict";

  // Safe storage wrapper with graceful in-memory fallback when localStorage is blocked or unavailable.
  var memoryStore = Object.create(null);

  function getBrowserStorage() {
    try {
      var ls = window.localStorage;
      if (!ls) return null;
      return ls;
    } catch (_err) {
      return null;
    }
  }

  var safeStorage = {
    getItem: function (key) {
      var ls = getBrowserStorage();
      if (ls) {
        try {
          return ls.getItem(key);
        } catch (_err) {
          // Fall through to in-memory store
        }
      }
      return Object.prototype.hasOwnProperty.call(memoryStore, key)
        ? memoryStore[key]
        : null;
    },
    setItem: function (key, value) {
      var strVal = String(value);
      memoryStore[key] = strVal;
      var ls = getBrowserStorage();
      if (ls) {
        try {
          ls.setItem(key, strVal);
        } catch (_err) {
          // Persisted in memory fallback only
        }
      }
    },
    removeItem: function (key) {
      delete memoryStore[key];
      var ls = getBrowserStorage();
      if (ls) {
        try {
          ls.removeItem(key);
        } catch (_err) {
          // Removed from memory fallback only
        }
      }
    },
  };

  window.ciIdsStorage = safeStorage;

  var STATE_KEY = "ci-ids-deep-reading-v1";

  function defaultState() {
    return {
      lastLesson: null,
      bookmarks: {},
      read: {},
      explain: {},
    };
  }

  function loadState() {
    var raw = safeStorage.getItem(STATE_KEY);
    if (!raw) return defaultState();
    try {
      var parsed = JSON.parse(raw);
      if (!parsed || typeof parsed !== "object") return defaultState();
      return {
        lastLesson:
          typeof parsed.lastLesson === "string" ? parsed.lastLesson : null,
        bookmarks:
          parsed.bookmarks && typeof parsed.bookmarks === "object"
            ? parsed.bookmarks
            : {},
        read:
          parsed.read && typeof parsed.read === "object" ? parsed.read : {},
        explain:
          parsed.explain && typeof parsed.explain === "object"
            ? parsed.explain
            : {},
      };
    } catch (_err) {
      return defaultState();
    }
  }

  function saveState(state) {
    try {
      safeStorage.setItem(STATE_KEY, JSON.stringify(state));
    } catch (_err) {
      // Ignore serialization errors
    }
  }

  function initReadingExperience() {
    var section = document.getElementById("reading");
    if (!section) return;

    var state = loadState();
    var activeFilter = "all";

    var lessonEls = Array.prototype.slice.call(
      section.querySelectorAll("details.lesson-card[data-lesson]")
    );
    var reviewEls = Array.prototype.slice.call(
      section.querySelectorAll(".mixed-review-card")
    );
    var filterBtns = Array.prototype.slice.call(
      section.querySelectorAll(".reading-filter-btn[data-filter]")
    );
    var emptyStateEl = document.getElementById("reading-empty-state");
    var resumeBanner = document.getElementById("resume-banner");
    var resumeLabel = document.getElementById("resume-label");
    var resumeTitle = document.getElementById("resume-title");
    var resumeLink = document.getElementById("resume-lesson-link");

    var lessonMap = Object.create(null);
    lessonEls.forEach(function (el) {
      var id = el.getAttribute("data-lesson");
      if (id) lessonMap[id] = el;
    });

    function getLessonMeta(id) {
      var el = lessonMap[id];
      if (!el) return null;
      return {
        id: id,
        num: el.getAttribute("data-lesson-num") || "",
        title: el.getAttribute("data-lesson-title") || id,
        el: el,
      };
    }

    function updateResumeBanner() {
      if (!resumeBanner || !resumeLink || !resumeTitle || !resumeLabel) return;
      var targetId =
        state.lastLesson && lessonMap[state.lastLesson]
          ? state.lastLesson
          : lessonEls[0]
          ? lessonEls[0].getAttribute("data-lesson")
          : null;
      var meta = targetId ? getLessonMeta(targetId) : null;
      if (!meta) return;

      var isReturning = Boolean(
        state.lastLesson && lessonMap[state.lastLesson]
      );
      resumeLabel.textContent = isReturning
        ? "Resume where you left off"
        : "Suggested starting point";
      resumeTitle.textContent = "Lesson " + meta.num + ": " + meta.title;
      resumeLink.setAttribute("href", "#" + meta.id);
      resumeLink.setAttribute("data-target", meta.id);
      resumeLink.textContent = isReturning ? "Resume" : "Open Lesson 1";
    }

    function updateLessonIndicators(el) {
      var id = el.getAttribute("data-lesson");
      var isBookmarked = Boolean(state.bookmarks[id]);
      var isRead = Boolean(state.read[id]);
      var isExplain = Boolean(state.explain[id]);

      var bmBtn = el.querySelector(".lesson-bookmark-btn");
      if (bmBtn) {
        bmBtn.setAttribute("aria-pressed", isBookmarked ? "true" : "false");
        bmBtn.classList.toggle("is-active", isBookmarked);
        bmBtn.textContent = isBookmarked ? "★ Bookmarked" : "☆ Bookmark";
      }

      var readCb = el.querySelector(".lesson-read-cb");
      if (readCb) {
        readCb.checked = isRead;
      }

      var explainCb = el.querySelector(".lesson-explain-cb");
      if (explainCb) {
        explainCb.checked = isExplain;
      }

      var statusEl = el.querySelector(".lesson-status-tags");
      if (statusEl) {
        var tags = [];
        if (isBookmarked) tags.push("Bookmarked");
        if (isRead) tags.push("Read");
        if (isExplain) tags.push("Can explain");
        statusEl.textContent = tags.length ? " · " + tags.join(" · ") : "";
      }
    }

    function updateFilterCounts() {
      var bookmarkedCount = 0;
      var practicingCount = 0;
      lessonEls.forEach(function (el) {
        var id = el.getAttribute("data-lesson");
        if (state.bookmarks[id]) bookmarkedCount += 1;
        if (!state.explain[id]) practicingCount += 1;
      });

      filterBtns.forEach(function (btn) {
        var f = btn.getAttribute("data-filter");
        if (f === "all") {
          btn.textContent = "All (" + lessonEls.length + ")";
        } else if (f === "bookmarked") {
          btn.textContent =
            bookmarkedCount > 0
              ? "Bookmarked (" + bookmarkedCount + ")"
              : "Bookmarked";
        } else if (f === "practicing") {
          btn.textContent = "Still practicing (" + practicingCount + ")";
        }
      });
    }

    function applyFilter(filterName) {
      activeFilter = filterName;
      filterBtns.forEach(function (btn) {
        btn.classList.toggle(
          "active",
          btn.getAttribute("data-filter") === activeFilter
        );
      });

      var visibleCount = 0;
      lessonEls.forEach(function (el) {
        var id = el.getAttribute("data-lesson");
        var show = true;
        if (activeFilter === "bookmarked") {
          show = Boolean(state.bookmarks[id]);
        } else if (activeFilter === "practicing") {
          show = !state.explain[id];
        }
        el.style.display = show ? "" : "none";
        if (show) visibleCount += 1;
      });

      reviewEls.forEach(function (rev) {
        rev.style.display = activeFilter === "all" ? "" : "none";
      });

      if (emptyStateEl) {
        if (visibleCount === 0) {
          emptyStateEl.hidden = false;
          if (activeFilter === "bookmarked") {
            emptyStateEl.textContent =
              "No bookmarked lessons yet. Open any lesson and tap Bookmark to keep it here.";
          } else {
            emptyStateEl.textContent =
              'You marked "I can explain this" on all 8 lessons. Switch to All (8) to review any lesson.';
          }
        } else {
          emptyStateEl.hidden = true;
        }
      }
    }

    function recordLastLesson(id) {
      if (!id || !lessonMap[id]) return;
      state.lastLesson = id;
      saveState(state);
      updateResumeBanner();
    }

    function openAndScrollToLesson(id) {
      var meta = getLessonMeta(id);
      if (!meta) return;
      if (meta.el.style.display === "none") {
        applyFilter("all");
      }
      meta.el.open = true;
      recordLastLesson(id);
      if (typeof meta.el.scrollIntoView === "function") {
        meta.el.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    }

    // Bind lesson events
    lessonEls.forEach(function (el) {
      var id = el.getAttribute("data-lesson");
      updateLessonIndicators(el);

      var summary = el.querySelector(":scope > summary");
      if (summary) {
        summary.addEventListener("click", function () {
          recordLastLesson(id);
        });
      }

      el.addEventListener("toggle", function () {
        if (el.open) {
          recordLastLesson(id);
        }
      });

      var bmBtn = el.querySelector(".lesson-bookmark-btn");
      if (bmBtn) {
        bmBtn.addEventListener("click", function () {
          state.bookmarks[id] = !state.bookmarks[id];
          state.lastLesson = id;
          saveState(state);
          updateLessonIndicators(el);
          updateFilterCounts();
          updateResumeBanner();
          if (activeFilter === "bookmarked") {
            applyFilter(activeFilter);
          }
        });
      }

      var readCb = el.querySelector(".lesson-read-cb");
      if (readCb) {
        readCb.addEventListener("change", function () {
          state.read[id] = Boolean(readCb.checked);
          state.lastLesson = id;
          saveState(state);
          updateLessonIndicators(el);
          updateFilterCounts();
          updateResumeBanner();
        });
      }

      var explainCb = el.querySelector(".lesson-explain-cb");
      if (explainCb) {
        explainCb.addEventListener("change", function () {
          state.explain[id] = Boolean(explainCb.checked);
          state.lastLesson = id;
          saveState(state);
          updateLessonIndicators(el);
          updateFilterCounts();
          updateResumeBanner();
          if (activeFilter === "practicing") {
            applyFilter(activeFilter);
          }
        });
      }
    });

    // Filter buttons
    filterBtns.forEach(function (btn) {
      btn.addEventListener("click", function () {
        applyFilter(btn.getAttribute("data-filter") || "all");
      });
    });

    // Resume banner link
    if (resumeLink) {
      resumeLink.addEventListener("click", function (ev) {
        var targetId = resumeLink.getAttribute("data-target");
        if (targetId && lessonMap[targetId]) {
          ev.preventDefault();
          openAndScrollToLesson(targetId);
        }
      });
    }

    // Previous / Next navigation links inside lessons
    var navLinks = Array.prototype.slice.call(
      section.querySelectorAll("a.lesson-nav-link[data-target]")
    );
    navLinks.forEach(function (link) {
      link.addEventListener("click", function (ev) {
        var targetId = link.getAttribute("data-target");
        if (targetId && lessonMap[targetId]) {
          ev.preventDefault();
          openAndScrollToLesson(targetId);
        }
      });
    });

    // Support direct hash navigation like #lesson-3
    if (window.location.hash && window.location.hash.indexOf("#lesson-") === 0) {
      var hashId = window.location.hash.slice(1);
      if (lessonMap[hashId]) {
        lessonMap[hashId].open = true;
        recordLastLesson(hashId);
      }
    }

    updateFilterCounts();
    updateResumeBanner();
    applyFilter("all");
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", initReadingExperience);
  } else {
    initReadingExperience();
  }
})();
