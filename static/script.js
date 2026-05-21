// Tab switching functionality
        function showLogin() {
            document.getElementById('login-form').style.display = 'block';
            document.getElementById('signup-form').style.display = 'none';
            document.querySelectorAll('.tab-button').forEach(btn => btn.classList.remove('active'));
            event.target.classList.add('active');
            clearAlerts();
        }

        function showSignup() {
            document.getElementById('login-form').style.display = 'none';
            document.getElementById('signup-form').style.display = 'block';
            document.querySelectorAll('.tab-button').forEach(btn => btn.classList.remove('active'));
            event.target.classList.add('active');
            clearAlerts();
        }

        // Alert functions
        function showAlert(message, type = 'danger') {
            const alertContainer = document.getElementById('alert-container');
            const alert = document.createElement('div');
            alert.className = `alert alert-${type} alert-custom text-white mb-3`;
            alert.innerHTML = `
                <strong>${type === 'success' ? 'Success!' : 'Error!'}</strong> ${message}
                <button type="button" class="btn-close btn-close-white" onclick="this.parentElement.remove()"></button>
            `;
            alertContainer.appendChild(alert);
            
            // Auto remove after 5 seconds
            setTimeout(() => {
                if (alert.parentNode) {
                    alert.remove();
                }
            }, 5000);
        }

        function clearAlerts() {
            document.getElementById('alert-container').innerHTML = '';
        }

        // Form handlers
        async function handleLogin(event) {
            event.preventDefault();
            clearAlerts();
            
            const email = document.getElementById('login-email').value;
            const password = document.getElementById('login-password').value;
            
            try {
                const response = await fetch('/login', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                    },
                    body: JSON.stringify({ email, password })
                });
                
                const data = await response.json();
                
                if (response.ok) {
                    showAlert('Login successful! Welcome back!', 'success');
                    // Redirect to dashboard or home page
                    setTimeout(() => {
                        window.location.href = '/dashboard';
                    }, 1500);
                } else {
                    showAlert(data.error || 'Login failed. Please try again.');
                }
            } catch (error) {
                showAlert('Network error. Please check your connection.');
            }
        }

        async function handleSignup(event) {
    event.preventDefault();
    clearAlerts();

    const username = document.getElementById('signup-username').value;
    const email = document.getElementById('signup-email').value;
    const password = document.getElementById('signup-password').value;
    const confirmPassword = document.getElementById('signup-confirm-password').value;

    // Client-side validation
    if (password !== confirmPassword) {
        showAlert('Passwords do not match!');
        return;
    }

    if (password.length < 6) {
        showAlert('Password must be at least 6 characters long!');
        return;
    }

    try {
        const response = await fetch('/signup', {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json',
            },
            body: JSON.stringify({ username, email, password })
        });

        const data = await response.json();

        if (response.ok) {
            showAlert('Account created successfully! Please login.', 'success');

            // ✅ Stop execution here so `catch` doesn’t run
            setTimeout(() => {
                showLogin();
            }, 2000);

            return;  // ⬅️ Important: prevent reaching `catch`!
        } else {
            showAlert(data.error || 'Signup failed. Please try again.');
        }

    } catch (error) {
        console.error("Signup Error:", error);
        showAlert('Network error. Please check your connection.');
    }
}
