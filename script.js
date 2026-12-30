// Small client-side enhancements for the dashboard.
document.querySelectorAll('input[type="number"]').forEach((input) => {
  input.addEventListener('input', () => {
    if (input.name === 'syn_ratio' && Number(input.value) > 1) {
      input.setCustomValidity('SYN ratio must be between 0 and 1.');
    } else {
      input.setCustomValidity('');
    }
  });
});
