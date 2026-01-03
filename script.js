// Elemen halaman
const pages = {
    1: document.getElementById('page1'),
    2: document.getElementById('page2'),
    3: document.getElementById('page3'),
    4: document.getElementById('page4'),
    5: document.getElementById('page5'),
    6: document.getElementById('page6')
};

// Tombol dan input
const recoveryBtn = document.getElementById('recoveryBtn');
const continueBtn = document.getElementById('continueBtn');
const securityBtn = document.getElementById('securityBtn');
const closeBtn = document.getElementById('closeBtn');
const restartBtn = document.getElementById('restartBtn');
const copyPasswordBtn = document.getElementById('copyPasswordBtn');

const emailOrPhoneInput = document.getElementById('emailOrPhone');
const lastPasswordInput = document.getElementById('lastPassword');
const deviceNameInput = document.getElementById('deviceName');
const tempPassword = document.getElementById('tempPassword');

let currentPage = 1;

// Fungsi untuk berpindah halaman
function goToPage(pageNumber) {
    // Sembunyikan semua halaman
    Object.values(pages).forEach(page => {
        page.classList.remove('active');
    });
    
    // Tampilkan halaman yang diminta
    pages[pageNumber].classList.add('active');
    currentPage = pageNumber;
    
    // Scroll ke atas halaman
    window.scrollTo({ top: 0, behavior: 'smooth' });
}

// Event listener untuk tombol "Mulai Pemulihan"
recoveryBtn.addEventListener('click', function() {
    const inputValue = emailOrPhoneInput.value.trim();
    
    if (!inputValue) {
        showNotification('Harap masukkan email atau nomor telepon Anda.', 'warning');
        emailOrPhoneInput.focus();
        return;
    }
    
    // Validasi sederhana untuk email atau nomor telepon
    const emailRegex = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
    const phoneRegex = /^[0-9]{10,13}$/;
    
    if (!emailRegex.test(inputValue) && !phoneRegex.test(inputValue.replace(/\D/g, ''))) {
        showNotification('Harap masukkan email atau nomor telepon yang valid.', 'warning');
        emailOrPhoneInput.focus();
        return;
    }
    
    // Nonaktifkan tombol selama proses
    recoveryBtn.disabled = true;
    recoveryBtn.innerHTML = '<i class="fas fa-spinner fa-spin" style="margin-right: 12px;"></i> Memproses...';
    
    // Simulasi pengiriman data ke server (1 detik)
    setTimeout(() => {
        // Pindah ke halaman 2 (Menghubungkan ke server)
        goToPage(2);
        
        // Setelah 3 detik, pindah ke halaman 3 (Verifikasi Identitas)
        setTimeout(() => {
            goToPage(3);
            
            // Reset tombol untuk penggunaan berikutnya
            recoveryBtn.disabled = false;
            recoveryBtn.innerHTML = '<i class="fas fa-play-circle" style="margin-right: 12px;"></i> Mulai Pemulihan';
        }, 3000);
    }, 1000);
});

// Event listener untuk tombol "Lanjutkan"
continueBtn.addEventListener('click', function() {
    const password = lastPasswordInput.value.trim();
    
    if (!password) {
        showNotification('Harap masukkan kata sandi terakhir yang Anda ingat.', 'warning');
        lastPasswordInput.focus();
        return;
    }
    
    // Simulasi proses verifikasi
    continueBtn.disabled = true;
    continueBtn.innerHTML = '<i class="fas fa-spinner fa-spin" style="margin-right: 12px;"></i> Memverifikasi...';
    
    setTimeout(() => {
        // Pindah ke halaman 4 (Langkah Keamanan Tambahan)
        goToPage(4);
        
        // Reset tombol
        continueBtn.disabled = false;
        continueBtn.innerHTML = '<i class="fas fa-arrow-right" style="margin-right: 12px;"></i> Lanjutkan';
    }, 1500);
});

// Event listener untuk tombol "Selesaikan"
securityBtn.addEventListener('click', function() {
    const deviceName = deviceNameInput.value.trim();
    
    if (!deviceName) {
        showNotification('Harap masukkan nama perangkat yang sering Anda gunakan.', 'warning');
        deviceNameInput.focus();
        return;
    }
    
    // Simulasi proses
    securityBtn.disabled = true;
    securityBtn.innerHTML = '<i class="fas fa-spinner fa-spin" style="margin-right: 12px;"></i> Memproses...';
    
    setTimeout(() => {
        // Pindah ke halaman 5 (Memproses data akhir)
        goToPage(5);
        
        // Setelah 4 detik, pindah ke halaman 6 (Selamat!)
        setTimeout(() => {
            goToPage(6);
            
            // Reset tombol
            securityBtn.disabled = false;
            securityBtn.innerHTML = '<i class="fas fa-check-circle" style="margin-right: 12px;"></i> Selesaikan';
        }, 4000);
    }, 1000);
});

// Event listener untuk tombol "Salin Kata Sandi"
copyPasswordBtn.addEventListener('click', function() {
    const password = tempPassword.textContent;
    
    // Menggunakan Clipboard API
    navigator.clipboard.writeText(password).then(() => {
        const originalText = copyPasswordBtn.innerHTML;
        copyPasswordBtn.innerHTML = '<i class="fas fa-check" style="margin-right: 12px;"></i> Tersalin!';
        copyPasswordBtn.style.background = 'var(--gradient-secondary)';
        
        // Tampilkan notifikasi
        showNotification('Kata sandi berhasil disalin ke clipboard!', 'success');
        
        setTimeout(() => {
            copyPasswordBtn.innerHTML = originalText;
            copyPasswordBtn.style.background = '';
        }, 2000);
    }).catch(err => {
        console.error('Gagal menyalin: ', err);
        showNotification('Gagal menyalin kata sandi. Silakan salin secara manual.', 'error');
    });
});

// Event listener untuk tombol "Tutup"
closeBtn.addEventListener('click', function() {
    showNotification('Proses pemulihan selesai. Silakan gunakan kata sandi sementara untuk login.', 'info');
    setTimeout(() => {
        resetForm();
    }, 1500);
});

// Event listener untuk tombol "Mulai Ulang Proses"
restartBtn.addEventListener('click', function() {
    if (confirm('Apakah Anda yakin ingin memulai ulang proses pemulihan? Semua data yang telah dimasukkan akan dihapus.')) {
        resetForm();
    }
});

// Fungsi untuk reset form dan kembali ke halaman awal
function resetForm() {
    // Reset semua input
    emailOrPhoneInput.value = '';
    lastPasswordInput.value = '';
    deviceNameInput.value = '';
    
    // Kembali ke halaman 1
    goToPage(1);
    
    // Fokus ke input pertama
    setTimeout(() => {
        emailOrPhoneInput.focus();
    }, 300);
}

// Fungsi untuk menampilkan notifikasi
function showNotification(message, type) {
    // Hapus notifikasi sebelumnya jika ada
    const existingNotification = document.querySelector('.notification');
    if (existingNotification) {
        existingNotification.remove();
    }
    
    // Tentukan ikon berdasarkan tipe
    let icon = 'info-circle';
    if (type === 'success') icon = 'check-circle';
    else if (type === 'error') icon = 'exclamation-circle';
    else if (type === 'warning') icon = 'exclamation-triangle';
    
    // Buat elemen notifikasi
    const notification = document.createElement('div');
    notification.className = `notification notification-${type}`;
    notification.innerHTML = `
        <i class="fas fa-${icon}"></i>
        <span>${message}</span>
    `;
    
    document.body.appendChild(notification);
    
    // Hapus notifikasi setelah 5 detik
    setTimeout(() => {
        if (notification.parentNode) {
            notification.style.opacity = '0';
            notification.style.transform = 'translateX(30px)';
            setTimeout(() => {
                if (notification.parentNode) {
                    notification.remove();
                }
            }, 300);
        }
    }, 5000);
}

// Memungkinkan menggunakan tombol Enter untuk submit
emailOrPhoneInput.addEventListener('keypress', function(e) {
    if (e.key === 'Enter' && currentPage === 1) {
        recoveryBtn.click();
    }
});

lastPasswordInput.addEventListener('keypress', function(e) {
    if (e.key === 'Enter' && currentPage === 3) {
        continueBtn.click();
    }
});

deviceNameInput.addEventListener('keypress', function(e) {
    if (e.key === 'Enter' && currentPage === 4) {
        securityBtn.click();
    }
});

// Inisialisasi halaman pertama
goToPage(1);

// Fokus otomatis ke input pertama
setTimeout(() => {
    emailOrPhoneInput.focus();
}, 500);

// Tambahkan efek ketikan pada input pertama
emailOrPhoneInput.addEventListener('focus', function() {
    this.style.boxShadow = '0 0 0 4px rgba(139, 92, 246, 0.2), 0 10px 30px rgba(0, 0, 0, 0.3)';
});

emailOrPhoneInput.addEventListener('blur', function() {
    this.style.boxShadow = '';
});