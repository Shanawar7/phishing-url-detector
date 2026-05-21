// Dashboard JavaScript Functionality - Clean Version
// This version focuses on UI/UX and dashboard features only
// Actual phishing detection will be handled by your AI/ML model


document.addEventListener('DOMContentLoaded', function() {
    initializeDashboard();
    initializeCharts();
    initializeEventListeners();
    loadDashboardData(); // Initial load
    startRealTimeUpdates(); // Start real-time updates
});

function initializeDashboard() {
    console.log('Dashboard initialized');
    setActiveSidebarLink();
    initializeTooltips();
    addCustomStyles();
}

let scanResultsHistory = [];  // Used for report download
let threatChart;
let scanChart;

// ✅ Use actual URL path for Flask-based routing
function setActiveSidebarLink() {
    const currentPath = window.location.pathname.replace(/\/$/, ''); // remove trailing slash
    const sidebarLinks = document.querySelectorAll('.sidebar-link');

    sidebarLinks.forEach(link => {
        const linkPath = link.getAttribute('href').replace(/\/$/, ''); // remove trailing slash

        link.classList.remove('active');
        if (linkPath === currentPath) {
            link.classList.add('active');
        }
    });
}

// Mobile Sidebar Toggle
function toggleSidebar() {
    const sidebar = document.querySelector('.sidebar');
    sidebar.classList.toggle('active');
}

function initializeEventListeners() {
    // Sidebar toggle for mobile
    const sidebarToggle = document.querySelector('.sidebar-toggle');
    if (sidebarToggle) {
        sidebarToggle.addEventListener('click', toggleSidebar);
    }

    // ✅ Sidebar navigation now uses full page loads via normal <a href>

    // Profile dropdown
    const profileBtn = document.querySelector('.profile-btn');
    const profileDropdown = document.querySelector('.profile-dropdown');

    if (profileBtn && profileDropdown) {
        profileBtn.addEventListener('click', function(e) {
            e.stopPropagation();
            profileDropdown.classList.toggle('hidden');
        });

        document.addEventListener('click', function () {
            profileDropdown.classList.add('hidden');
        });
    }

    // Quick action buttons
    const quickActionBtns = document.querySelectorAll('.quick-action-btn');
    quickActionBtns.forEach(btn => {
        btn.addEventListener('click', function () {
            const action = this.textContent.trim();
            handleQuickAction(action);
        });
    });

    // Notification button
    const notificationBtn = document.querySelector('.notification-btn');
    if (notificationBtn) {
        notificationBtn.addEventListener('click', function () {
            showNotifications();
        });
    }

    // Table row actions
    const tableActionBtns = document.querySelectorAll('tbody button');
    tableActionBtns.forEach(btn => {
        btn.addEventListener('click', function (e) {
            e.stopPropagation();
            const action = this.querySelector('i').className;
            const row = this.closest('tr');
            handleTableAction(action, row);
        });
    });
}
// Quick Actions
function handleQuickAction(action) {
    switch(action) {
        case 'Scan Single Link':
            showScanModal();
            break;
        case 'Bulk Scan':
            showBulkScanModal();
            break;
        case 'Download Report':
            downloadReport();
            break;
    }
}

// Show scan modal
function showScanModal() {
    const modal = createModal('Scan Single Link', `
        <div class="mb-4">
            <label for="url-input" class="block text-sm font-medium text-gray-300 mb-2">Enter URL to scan:</label>
            <input type="url" id="url-input" class="w-full px-3 py-2 bg-gray-700 border border-gray-600 rounded-md text-white focus:outline-none focus:ring-2 focus:ring-blue-500" placeholder="https://example.com">
        </div>
        <div class="mb-4">
            <label class="flex items-center">
                <input type="checkbox" id="deep-scan" class="mr-2">
                <span class="text-sm text-gray-300">Enable deep scan</span>
            </label>
        </div>
        <div class="flex justify-end space-x-3">
            <button onclick="closeModal()" class="px-4 py-2 bg-gray-600 text-white rounded-md hover:bg-gray-700">Cancel</button>
            <button onclick="submitScan()" class="px-4 py-2 bg-blue-600 text-white rounded-md hover:bg-blue-700">Scan Now</button>
        </div>
    `);
    
    document.body.appendChild(modal);
}

// Show bulk scan modal
function showBulkScanModal() {
    const modal = createModal('Bulk Scan', `
        <div class="mb-4">
            <label for="file-input" class="block text-sm font-medium text-gray-300 mb-2">Upload CSV file with URLs:</label>
            <input type="file" id="file-input" accept=".csv,.txt" class="w-full px-3 py-2 bg-gray-700 border border-gray-600 rounded-md text-white focus:outline-none focus:ring-2 focus:ring-blue-500">
        </div>
        <div class="mb-4">
            <p class="text-sm text-gray-400">Or paste URLs (one per line):</p>
            <textarea id="urls-textarea" rows="5" class="w-full px-3 py-2 bg-gray-700 border border-gray-600 rounded-md text-white focus:outline-none focus:ring-2 focus:ring-blue-500" placeholder="https://example1.com
https://example2.com
https://example3.com"></textarea>
        </div>
        <div class="flex justify-end space-x-3">
            <button onclick="closeModal()" class="px-4 py-2 bg-gray-600 text-white rounded-md hover:bg-gray-700">Cancel</button>
            <button onclick="submitBulkScan()" class="px-4 py-2 bg-green-600 text-white rounded-md hover:bg-green-700">Start Bulk Scan</button>
        </div>
    `);
    
    document.body.appendChild(modal);
}

function submitScan() {
    const urlInput = document.getElementById('url-input');
    const url = urlInput.value.trim();

    if (!url) {
        showAlert('Please enter a URL to scan', 'danger');
        return;
    }

    if (!isValidURL(url)) {
        showAlert('Invalid URL format', 'danger');
        return;
    }

    closeModal();
    showLoadingIndicator('Scanning URL...');

    fetch('http://localhost:5000/predict', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url })
    })
    .then(res => res.json())
    .then(data => {
        hideLoadingIndicator();

        if (data.status === 'success') {
            // ✅ Save result to global history array
            if (typeof scanResultsHistory !== 'undefined') {
                scanResultsHistory.push({
                    timestamp: new Date().toISOString(),
                    url: data.url,
                    prediction: data.prediction,
                    confidence: data.confidence,
                    riskFactors: (data.risk_factors || []).join('; ')
                });
                
            }

            const result = data.prediction;
            const confidence = data.confidence;
            const color = data.is_phishing ? 'danger' : 'success';

            // Send result to backend to store in DB
fetch('/store_scan', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
        url: data.url,
        prediction: data.prediction,
        confidence: data.confidence,
        risk_factors: (data.risk_factors || []).join(', ')
    })
});


            showAlert(`URL: ${data.url}<br>Prediction: <b>${result}</b><br>Confidence: ${confidence}%`, color);
        } else {
            showAlert('Scan failed: ' + (data.message || 'Unknown error'), 'danger');
        }
    })
    .catch(err => {
        hideLoadingIndicator();
        console.error(err);
        showAlert('Failed to contact prediction API', 'danger');
    });
}


// Submit bulk scan (will call your AI/ML model)
function submitBulkScan() {
    const fileInput = document.getElementById('file-input');
    const urlsTextarea = document.getElementById('urls-textarea');
    
    let urls = [];
    
    if (fileInput.files.length > 0) {
        const file = fileInput.files[0];
        const reader = new FileReader();
        reader.onload = function(e) {
            const content = e.target.result;
            urls = content.split('\n').filter(url => url.trim() !== '');
            processBulkScanSubmission(urls);
        };
        reader.readAsText(file);
    } else if (urlsTextarea.value.trim()) {
        urls = urlsTextarea.value.trim().split('\n').filter(url => url.trim() !== '');
        processBulkScanSubmission(urls);
    } else {
        showAlert('Please provide URLs to scan', 'danger');
        return;
    }
    
    closeModal();
}

// Process bulk scan submission
function processBulkScanSubmission(urls) {
    const validUrls = urls.filter(url => isValidURL(url.trim()));

    if (validUrls.length === 0) {
        showAlert('No valid URLs found', 'danger');
        return;
    }

    showLoadingIndicator(`Submitting ${validUrls.length} URLs for scanning...`);

    fetch('http://localhost:5000/batch_predict', {
        method: 'POST',
        headers: {
            'Content-Type': 'application/json'
        },
        body: JSON.stringify({ urls: validUrls })
    })
    .then(response => response.json())
    .then(data => {
        hideLoadingIndicator();

        if (data.status === 'success') {
            const results = data.results;
            results.forEach(item => {
                scanResultsHistory.push({
                    timestamp: new Date().toISOString(),
                    url: item.url,
                    prediction: item.prediction,
                    confidence: item.confidence,
                    riskFactors: (item.risk_factors || []).join('; ')
                });
            });
            results.forEach(item => {
    fetch('/store_scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
            url: item.url,
            prediction: item.prediction,
            confidence: item.confidence,
            risk_factors: (item.risk_factors || []).join(', ')
        })
    });
});


            let message = `<b>Bulk Scan Completed</b><br><ul>`;
            for (const result of results) {
                message += `<li>${result.url} — <b>${result.prediction}</b> (${result.confidence}% confidence)</li>`;
            }
            message += `</ul>`;

            showAlert(message, 'info');
            console.log('Bulk Scan Results:', results);
        } else {
            showAlert('Scan failed: ' + (data.message || 'Unknown error'), 'danger');
        }
    })
    .catch(err => {
        hideLoadingIndicator();
        console.error(err);
        showAlert('Error contacting the bulk scan API.', 'danger');
    });
}


// Create modal
function createModal(title, content) {
    const modal = document.createElement('div');
    modal.className = 'fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50';
    modal.innerHTML = `
        <div class="bg-gray-800 p-6 rounded-lg shadow-xl max-w-md w-full mx-4">
            <h3 class="text-xl font-bold text-white mb-4">${title}</h3>
            ${content}
        </div>
    `;
    return modal;
}

// Close modal
function closeModal() {
    const modal = document.querySelector('.fixed.inset-0');
    if (modal) {
        modal.remove();
    }
}

// Table actions
function handleTableAction(action, row) {
    const url = row.querySelector('td:first-child div').textContent.trim();
    
    if (action.includes('fa-eye')) {
        showScanDetails(url);
    } else if (action.includes('fa-ban')) {
        blockURL(url);
    } else if (action.includes('fa-exclamation-triangle')) {
        flagURL(url);
    }
}

// Show scan details
function showScanDetails(url) {
    const modal = createModal('Scan Details', `
        <div class="space-y-4">
            <div>
                <h4 class="font-semibold text-gray-300">URL:</h4>
                <p class="text-sm text-gray-400 break-all">${url}</p>
            </div>
            <div>
                <h4 class="font-semibold text-gray-300">Scan Results:</h4>
                <div class="bg-gray-700 p-3 rounded mt-2">
                    <p class="text-sm text-gray-400">Detailed scan results will be populated by your AI/ML model</p>
                </div>
            </div>
        </div>
        <div class="flex justify-end space-x-3 mt-6">
            <button onclick="closeModal()" class="px-4 py-2 bg-gray-600 text-white rounded-md hover:bg-gray-700">Close</button>
        </div>
    `);
    
    document.body.appendChild(modal);
}

// Block URL
function blockURL(url) {
    closeModal();
    showAlert(`URL blocked: ${url}`, 'warning');
    updateTableRowStatus(url, 'Blocked');
}

// Flag URL
function flagURL(url) {
    showAlert(`URL flagged for review: ${url}`, 'warning');
    updateTableRowStatus(url, 'Flagged');
}

// Update table row status
function updateTableRowStatus(url, status) {
    const rows = document.querySelectorAll('tbody tr');
    rows.forEach(row => {
        const rowUrl = row.querySelector('td:first-child div').textContent.trim();
        if (rowUrl === url) {
            const statusCell = row.querySelector('td:nth-child(2)');
            statusCell.innerHTML = `<span class="status-badge bg-gray-500 text-white px-2 py-1 rounded-full text-xs">${status}</span>`;
        }
    });
}

// Notifications
function showNotifications() {
    const modal = createModal('Notifications', `
        <div class="space-y-4 max-h-96 overflow-y-auto">
            <p class="text-gray-400">No new notifications</p>
        </div>
        <div class="flex justify-between items-center mt-6">
            <button onclick="markAllAsRead()" class="text-sm text-blue-400 hover:text-blue-300">Mark all as read</button>
            <button onclick="closeModal()" class="px-4 py-2 bg-gray-600 text-white rounded-md hover:bg-gray-700">Close</button>
        </div>
    `);
    
    document.body.appendChild(modal);
}

// Mark all notifications as read
function markAllAsRead() {
    const badge = document.querySelector('.notification-badge');
    if (badge) {
        badge.style.display = 'none';
    }
    showAlert('All notifications marked as read', 'success');
    closeModal();
}

// Charts initialization
function initializeCharts() {
    const threatCtx = document.getElementById('threatChart').getContext('2d');
    threatChart = new Chart(threatCtx, {
        type: 'line',
        data: {
            labels: [],
            datasets: [
                {
                    label: 'Phishing',
                    data: [],
                    borderColor: '#ef4444',
                    backgroundColor: 'rgba(239, 68, 68, 0.1)',
                    tension: 0.4,
                    fill: true
                },
                {
                    label: 'Legitimate',
                    data: [],
                    borderColor: '#10b981',
                    backgroundColor: 'rgba(16, 185, 129, 0.1)',
                    tension: 0.4,
                    fill: true
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    labels: { color: '#d1d5db' }
                }
            },
            scales: {
                x: {
                    ticks: { color: '#9ca3af' },
                    grid: { color: 'rgba(156, 163, 175, 0.1)' }
                },
                y: {
                    ticks: { color: '#9ca3af' },
                    grid: { color: 'rgba(156, 163, 175, 0.1)' }
                }
            }
        }
    });

    const scanCtx = document.getElementById('scanChart').getContext('2d');
    scanChart = new Chart(scanCtx, {
        type: 'doughnut',
        data: {
            labels: [],
            datasets: [{
                data: [],
                backgroundColor: ['#10b981', '#f59e0b', '#ef4444'],
                borderColor: ['#059669', '#d97706', '#dc2626'],
                borderWidth: 2
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: 'bottom',
                    labels: {
                        color: '#d1d5db',
                        padding: 20
                    }
                }
            }
        }
    });
}
function updateCharts(data) {
    // Update threatChart
    const labels = data.daily_stats.map(row => {
        const d = new Date(row.date);
        return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
    });

    const phishingData = data.daily_stats.map(row => row.phishing);
    const legitimateData = data.daily_stats.map(row => row.legitimate);

    threatChart.data.labels = labels;
    threatChart.data.datasets[0].data = phishingData;
    threatChart.data.datasets[1].data = legitimateData;
    threatChart.update();

    // Update scanChart
    const distributionLabels = data.distribution.map(row => row.category);
    const distributionCounts = data.distribution.map(row => row.count);

    scanChart.data.labels = distributionLabels;
    scanChart.data.datasets[0].data = distributionCounts;
    scanChart.update();

    // ✅ Reveal charts and hide loading spinners
    document.getElementById('threatChartLoader').style.display = 'none';
    document.getElementById('scanChartLoader').style.display = 'none';
    document.getElementById('threatChart').classList.remove('hidden');
    document.getElementById('scanChart').classList.remove('hidden');
}

// Download report
function downloadReport() {
    if (!scanResultsHistory || scanResultsHistory.length === 0) {
        showAlert('No scan results available to download', 'warning');
        return;
    }

    const csvRows = [
        ['Timestamp', 'URL', 'Prediction', 'Confidence (%)', 'Risk Factors']
    ];

    scanResultsHistory.forEach(item => {
        csvRows.push([
            item.timestamp,
            item.url,
            item.prediction,
            item.confidence,
            item.riskFactors
        ]);
    });

    const csvContent = csvRows.map(e => e.join(',')).join('\n');
    const blob = new Blob([csvContent], { type: 'text/csv' });
    const url = window.URL.createObjectURL(blob);

    const a = document.createElement('a');
    a.href = url;
    const now = new Date().toISOString().split('T')[0];
    a.download = `phishing_report_${now}.csv`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);

    showAlert('Report downloaded successfully', 'success');
}

// Download file utility
function downloadFile(content, filename, contentType) {
    const blob = new Blob([content], { type: contentType });
    const url = window.URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    window.URL.revokeObjectURL(url);
}

// Utility functions
function isValidURL(string) {
    try {
        new URL(string);
        return true;
    } catch (_) {
        return false;
    }
}

// Show alert utility
function showAlert(message, type = 'info') {
    const alertContainer = document.getElementById('alert-container');
    const alertId = 'alert-' + Date.now();
    
    const alertClasses = {
        'success': 'bg-green-600 border-green-500 text-green-100',
        'danger': 'bg-red-600 border-red-500 text-red-100',
        'warning': 'bg-yellow-600 border-yellow-500 text-yellow-100',
        'info': 'bg-blue-600 border-blue-500 text-blue-100'
    };
    
    const alertHTML = `
        <div id="${alertId}" class="alert ${alertClasses[type]} border-l-4 p-4 rounded-md mb-4 opacity-0 transition-opacity duration-300">
            <div class="flex items-center">
                <div class="ml-3">
                    <p class="text-sm font-medium">${message}</p>
                </div>
                <button onclick="dismissAlert('${alertId}')" class="ml-auto flex-shrink-0 text-current hover:opacity-75">
                    <i class="fas fa-times"></i>
                </button>
            </div>
        </div>
    `;
    
    alertContainer.insertAdjacentHTML('beforeend', alertHTML);
    
    // Trigger animation
    setTimeout(() => {
        const alertElement = document.getElementById(alertId);
        if (alertElement) {
            alertElement.classList.remove('opacity-0');
            alertElement.classList.add('opacity-100');
        }
    }, 100);
    
    // Auto dismiss after 5 seconds
    setTimeout(() => {
        dismissAlert(alertId);
    }, 5000);
}

// Dismiss alert
function dismissAlert(alertId) {
    const alert = document.getElementById(alertId);
    if (alert) {
        alert.classList.add('opacity-0');
        setTimeout(() => {
            alert.remove();
        }, 300);
    }
}

// Loading indicator
function showLoadingIndicator(message = 'Loading...') {
    const loadingHTML = `
        <div id="loading-indicator" class="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50">
            <div class="bg-gray-800 p-6 rounded-lg shadow-xl flex items-center space-x-4">
                <div class="animate-spin rounded-full h-8 w-8 border-b-2 border-blue-500"></div>
                <span class="text-white font-medium">${message}</span>
            </div>
        </div>
    `;
    
    document.body.insertAdjacentHTML('beforeend', loadingHTML);
}

// Hide loading indicator
function hideLoadingIndicator() {
    const indicator = document.getElementById('loading-indicator');
    if (indicator) {
        indicator.remove();
    }
}

// Initialize tooltips
function initializeTooltips() {
    const tooltipElements = document.querySelectorAll('[data-tooltip]');
    tooltipElements.forEach(element => {
        element.addEventListener('mouseenter', showTooltip);
        element.addEventListener('mouseleave', hideTooltip);
    });
}

// Show tooltip
function showTooltip(event) {
    const element = event.target;
    const tooltipText = element.getAttribute('data-tooltip');
    
    const tooltip = document.createElement('div');
    tooltip.className = 'absolute bg-gray-900 text-white text-sm px-2 py-1 rounded shadow-lg z-50';
    tooltip.textContent = tooltipText;
    tooltip.id = 'tooltip';
    
    document.body.appendChild(tooltip);
    
    const rect = element.getBoundingClientRect();
    tooltip.style.left = rect.left + 'px';
    tooltip.style.top = (rect.top - tooltip.offsetHeight - 5) + 'px';
}

// Hide tooltip
function hideTooltip() {
    const tooltip = document.getElementById('tooltip');
    if (tooltip) {
        tooltip.remove();
    }
}

// Add custom styles
function addCustomStyles() {
    const style = document.createElement('style');
    style.textContent = `
        .sidebar {
            width: 250px;
            height: 100vh;
            position: fixed;
            left: 0;
            top: 0;
            z-index: 1000;
            transform: translateX(-100%);
            transition: transform 0.3s ease;
        }
        
        .sidebar.active {
            transform: translateX(0);
        }
        
        .main-content {
            margin-left: 0;
            transition: margin-left 0.3s ease;
        }
        
        @media (min-width: 768px) {
            .sidebar {
                transform: translateX(0);
            }
            
            .main-content {
                margin-left: 250px;
            }
        }
        
        .sidebar-link.active {
            background-color: #374151;
            color: #3b82f6;
        }
        
        .stats-card {
            transition: transform 0.2s ease;
        }
        
        .stats-card:hover {
            transform: translateY(-2px);
        }
        
        .quick-action-btn {
            transition: all 0.2s ease;
        }
        
        .quick-action-btn:hover {
            transform: translateY(-2px);
        }
        
        .notification-badge {
            position: absolute;
            top: -5px;
            right: -5px;
            min-width: 20px;
            height: 20px;
            border-radius: 50%;
            font-size: 10px;
            display: flex;
            align-items: center;
            justify-content: center;
        }
        
        .profile-dropdown {
            z-index: 1000;
        }
        
        .chart-container canvas {
            max-height: 300px;
        }
    `;
    document.head.appendChild(style);
}

// Real-time updates using actual API data
function startRealTimeUpdates() {
    setInterval(loadDashboardData, 30000); // every 30 seconds
}

function loadDashboardData() {
    fetch('/api/dashboard_stats')
        .then(res => {
            console.log("🟢 /api/dashboard_stats Response:", res);
            return res.json();
        })
        .then(data => {
            console.log("✅ Parsed Dashboard Stats:", data);
            if (data.error) throw new Error(data.error);

            document.getElementById('total-scans-count').textContent = data.total_scans;
            document.getElementById('safe-links-count').textContent = data.safe_links;
            document.getElementById('threats-detected-count').textContent = data.total_threats;
            document.getElementById('blocked-today-count').textContent = data.blocked_today;

            return fetch('/api/chart_data');
        })
        .then(res => {
            console.log("🟢 /api/chart_data Response:", res);
            return res.json();
        })
        .then(chartData => {
    console.log("✅ Chart Data Loaded:", chartData);

    if (!chartData.daily_stats || !chartData.distribution || !chartData.recent_scans) {
        throw new Error("One or more required fields missing in chart_data");
    }

    updateCharts(chartData);
    updateRecentScans(chartData.recent_scans);
})
        .catch(err => {
            console.error('❌ Final Catch Block:', err);
            showAlert('Failed to load dashboard or chart data', 'danger');
        });
}
function updateRecentScans(recentScans) {
    const table = document.getElementById('recentScansTable');
    table.innerHTML = ''; // Clear the "Loading..." message

    if (!recentScans || recentScans.length === 0) {
        table.innerHTML = `
            <tr>
                <td colspan="5" class="px-4 py-6 text-center text-gray-400">
                    No recent scans found.
                </td>
            </tr>
        `;
        return;
    }

    for (const scan of recentScans) {
        const color = scan.result === 'Phishing' ? 'red' :
                      scan.result === 'Suspicious' ? 'yellow' : 'green';

        const risk = scan.result === 'Phishing' ? 'High' :
                     scan.result === 'Suspicious' ? 'Medium' : 'Low';

        const riskColor = color === 'red' ? 'bg-red-500' :
                          color === 'yellow' ? 'bg-yellow-500' : 'bg-green-500';

        table.innerHTML += `
            <tr class="hover:bg-gray-700">
                <td class="px-4 py-3">
                    <div class="text-gray-300 truncate max-w-xs">${scan.url}</div>
                </td>
                <td class="px-4 py-3">
                    <span class="status-badge ${riskColor} text-white px-2 py-1 rounded-full text-xs">${scan.result}</span>
                </td>
                <td class="px-4 py-3">
                    <span class="risk-badge ${riskColor} text-white px-2 py-1 rounded-full text-xs">${risk}</span>
                </td>
                <td class="px-4 py-3 text-gray-400">${scan.scan_time}</td>
                <td class="px-4 py-3">
                    <button class="text-blue-400 hover:text-blue-300 mr-2">
                        <i class="fas fa-eye"></i>
                    </button>
                    <button class="text-${color}-400 hover:text-${color}-300">
                        <i class="fas ${color === 'yellow' ? 'fa-exclamation-triangle' : color === 'red' ? 'fa-ban' : 'fa-check'}"></i>
                    </button>
                </td>
            </tr>
        `;
    }
}

function getTimeAgo(dateString) {
    const now = new Date();
    const time = new Date(dateString);
    const diff = now - time;

    const mins = Math.floor(diff / 60000);
    if (mins < 1) return 'Just now';
    if (mins < 60) return `${mins} min ago`;
    const hrs = Math.floor(mins / 60);
    if (hrs < 24) return `${hrs} hr ago`;
    const days = Math.floor(hrs / 24);
    return `${days} day${days !== 1 ? 's' : ''} ago`;
}



