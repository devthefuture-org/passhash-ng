(function(){
  // Listen to both inputs and the algorithm <select>
  var inputs = document.querySelectorAll("input, select")
  var hash = document.getElementById("hash")
  var key = document.querySelector("#key")
  var tag = document.querySelector("#tag")
  var unmask = document.querySelector("#unmask")
  var unmasklabel = document.querySelector("#unmasklabel")
  var settings = document.querySelector("#settings")
  var options = document.querySelector("#options")
  var bump = document.querySelector("#bump")
  var copy = document.querySelector("#copy")
  var algo = document.querySelector("#algo")
  var showhint = document.querySelector("#showhint")
  var hint = document.querySelector("#hint")

  function generateConfig(e) {
    var cfg = '';
    var elements = document.querySelectorAll("input");
    for(var i = 0, element; element = elements[i]; i++) {
      if(element.checked === true && element.id != 'unmask'){
        cfg += element.value;
      }
    }
    return cfg;
  }


  var notyf = new Notyf();
  // Copy must never ship a stale value: wait for the in-flight derivation
  // (and any that supersedes it) before reading the field.
  var settled = function(){ return Promise.resolve(); }; // rebound in main()
  async function copyTextToClipboard() {
    await settled();
    if(!hash.value.length){
      return;
    }

    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(hash.value);
        notyf.confirm('Password copied to clipboard');
        return;
      }
    } catch (e) {
      // Fall back to execCommand path below
    }

    // Fallback for older browsers: select + execCommand
    try {
      hash.focus();
      hash.setSelectionRange(0, hash.value.length);
      if (document.execCommand('copy')) {
        notyf.confirm('Password copied to clipboard');
      } else {
        notyf.confirm('Unable to copy password to clipboard, press CTRL+C manually');
      }
    } catch (e2) {
      notyf.confirm('Unable to copy password to clipboard, press CTRL+C manually');
    }
  }

  function main() {

    var cfg = generateConfig()

    var num = cfg.replace( /^\D+/g, '');
    var elements = document.querySelectorAll("input");
    for(var i = 0, element; element = elements[i]; i++) {
      if(typeof element.type !== 'undefined' && element.type == 'radio') {
        element.checked = element.value == num ? true : false;
      }
      else if (typeof element.type !== 'undefined' && element.type == 'checkbox' && element.id != 'unmask') {
        element.checked = cfg.indexOf(element.value) != -1 ? true : false;
      }
    }

    unmask.classList.remove('hidden');
    unmasklabel.classList.remove('hidden');

    bump.addEventListener('click', function(e){
      tag.value = PassHashCommon.bumpSiteTag(tag.value);
      scheduleHashChange()
    });

    copy.addEventListener('click', function(e){
      copyTextToClipboard();
    });

    unmask.addEventListener('click', function(e){
      if(this.checked) {
        key.setAttribute('type', 'text');
      }
      else {
        key.setAttribute('type', 'password');
      }
    });
    options.addEventListener('click', function(e){
      var collapsed = settings.classList.toggle('hidden');
      options.setAttribute('aria-expanded', String(!collapsed));
    });

    // Options are visible by default
    if (settings && settings.classList.contains('hidden')) {
      settings.classList.remove('hidden');
    }
    if (options) {
      options.setAttribute('aria-expanded', 'true');
    }

    var hashChangeToken = 0;
    var lastDerivation = Promise.resolve();
    function scheduleHashChange(e){
      lastDerivation = hashChange(e);
      return lastDerivation;
    }
    // Resolves only when the field reflects the LATEST config: re-awaits as
    // long as new derivations superseded the one being awaited.
    settled = async function(){
      var t;
      do { t = hashChangeToken; await lastDerivation; } while (t !== hashChangeToken);
    };
    async function hashChange(e){
      var token = ++hashChangeToken;
      hash.classList.add('deriving');
      hash.value = '';
    var cfg = generateConfig();
    var hashWordSize = cfg.replace( /^\D+/g, '');
      var requireDigit = ( cfg.indexOf('d') != -1 ? true : false );
      var requirePunctuation = ( cfg.indexOf('p') != -1 ? true : false );
      var requireMixedCase = ( cfg.indexOf('m') != -1 ? true : false );
      var restrictSpecial = ( cfg.indexOf('r') != -1 ? true : false );
      var restrictDigits = ( cfg.indexOf('g') != -1 ? true : false );
      var hashValue = ''

      // Optional 2-character hint for verifying you typed the same master key.
      // SECURITY NOTE: this is additional information derived from the master key.
      var hintValue = '--'
      if (hint && showhint && showhint.checked && key.value) {
        if (algo && algo.value === 'v1') {
          hintValue = PassHashCommon.generateHashWord(key.value, key.value, 2, true, false, true, false, false);
        } else {
          try {
            // Derive a tiny deterministic hint under v2.
            // Use a fixed sitetag so it never collides with real site tags.
            hintValue = await PassHashV2.generateHashWord('passhash-ng:hint', key.value, 2, true, false, true, true, false);
          } catch (eHint) {
            hintValue = '--'
          }
        }
        hint.classList.remove('hidden');
      } else if (hint) {
        hint.classList.add('hidden');
      }
      if (hint) {
        hint.innerText = hintValue;
      }

      if(key.value && tag.value) {
        if (algo && algo.value === 'v1') {
          hashValue = PassHashCommon.generateHashWord(tag.value, key.value, hashWordSize, requireDigit, requirePunctuation, requireMixedCase, restrictSpecial, restrictDigits);
        } else {
          try {
            hashValue = await PassHashV2.generateHashWord(tag.value, key.value, parseInt(hashWordSize, 10), requireDigit, requirePunctuation, requireMixedCase, restrictSpecial, restrictDigits);
          } catch (err) {
            hashValue = '';
            if (token === hashChangeToken) {
              notyf.confirm('Unable to generate v2 password (WebCrypto error)');
            }
          }
        }
      }

      // Prevent stale async results from overwriting newer ones
      if (token !== hashChangeToken) {
        return;
      }
      hash.classList.remove('deriving');
      hash.value = hashValue
    }
    function selectAll(){
      this.setSelectionRange(0, this.value.length)
    }

    Array.from(inputs).forEach(function(input){
      if (input.id === 'unmask') return; // display-only: must not restart derivation
      input.addEventListener('input', scheduleHashChange);
    })

    hash.addEventListener('click', selectAll)
    hash.addEventListener('focus', selectAll)

    // Keyboard flow: Enter in the site tag jumps to the master key;
    // Enter in the master key derives (fresh, not stale) then copies.
    document.querySelector('form').addEventListener('submit', function(e){
      e.preventDefault();
    });
    tag.addEventListener('keydown', function(e){
      if (e.key === 'Enter') {
        e.preventDefault();
        key.focus();
      }
    });
    key.addEventListener('keydown', async function(e){
      if (e.key !== 'Enter') return;
      e.preventDefault();
      scheduleHashChange();
      copyTextToClipboard(); // settles internally before reading the field
    });

    // Theme override: '' = follow system; persisted per-site
    var themeBtns = document.querySelectorAll('.theme-btn');
    function applyTheme(t, persist){
      if (t === 'light' || t === 'dark') {
        document.documentElement.dataset.theme = t;
      } else {
        t = '';
        delete document.documentElement.dataset.theme;
      }
      if (persist) {
        try {
          if (t) localStorage.setItem('passhash-ng:theme', t);
          else localStorage.removeItem('passhash-ng:theme');
        } catch (e) { /* storage unavailable (private mode): theme stays session-only */ }
      }
      themeBtns.forEach(function(b){
        b.setAttribute('aria-pressed', String((b.dataset.themeSet || '') === t));
      });
    }
    themeBtns.forEach(function(b){
      b.addEventListener('click', function(){ applyTheme(this.dataset.themeSet, true); });
    });
    applyTheme(document.documentElement.dataset.theme || '', false);
  }

  main()

})()
