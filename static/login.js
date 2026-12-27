/* Login page: Log In / Sign Up tabs. The heading follows the tab, so
   Sign Up never says "Sign in to your dispatcher workspace" (also on
   a direct /login?tab=signup landing, which calls showTab below). */
function showTab(which) {
  var paneLogin = document.getElementById('pane-login');
  var paneSignup = document.getElementById('pane-signup');
  if (paneLogin) paneLogin.classList.toggle('hidden', which !== 'login');
  if (paneSignup) paneSignup.classList.toggle('hidden', which !== 'signup');
  var tabLogin = document.getElementById('tab-login');
  var tabSignup = document.getElementById('tab-signup');
  if (tabLogin) tabLogin.className = which === 'login' ? 'active' : '';
  if (tabSignup) tabSignup.className = which === 'signup' ? 'active' : '';
  /* Header offers only the other way in, never the open tab. */
  var headerLink = document.getElementById('header-auth-link');
  if (headerLink) {
    if (which === 'signup') {
      headerLink.textContent = 'Log In';
      headerLink.href = '/login';
    } else {
      headerLink.textContent = 'Sign Up';
      headerLink.href = '/login?tab=signup';
    }
  }
  var heading = document.getElementById('auth-heading');
  var subheading = document.getElementById('auth-subheading');
  if (heading) {
    heading.textContent = which === 'signup'
      ? 'Create your dispatcher workspace'
      : 'Sign in to your dispatcher workspace';
  }
  if (subheading) {
    subheading.textContent = which === 'signup'
      ? 'Sign up to scan MC numbers and see your carriers. Already have an account? Use the Log In tab.'
      : 'Log in to scan MC numbers and see your carriers. New here? Use the Sign Up tab.';
  }
}
document.querySelectorAll('[data-tab]').forEach(function (btn) {
  btn.addEventListener('click', function () { showTab(btn.dataset.tab); });
});
/* The public header links "Sign Up" to /login?tab=signup. Open that
   tab on load so the link lands on the sign-up form, not the login form. */
(function () {
  var params = new URLSearchParams(window.location.search);
  if (params.get('tab') === 'signup') showTab('signup');
})();
/* Show/hide password toggle (login + sign-up panes). No inline handlers:
   the button sits in.pw-wrap next to its input. */
document.querySelectorAll('.pw-toggle').forEach(function (btn) {
  btn.addEventListener('click', function () {
    var input = btn.parentElement && btn.parentElement.querySelector('input');
    if (!input) return;
    var show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    btn.textContent = show ? 'Hide' : 'Show';
    btn.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
    input.focus();
  });
});
