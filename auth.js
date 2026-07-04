/* auth.js
 * OTP-based access control:
 * 1. User requests access (Name + EmpID)
 * 2. Request saved to Firestore "access_requests"
 * 3. Admin approves → 6-digit OTP generated & saved
 * 4. User enters OTP → session created
 * 5. Admin can revoke access anytime
 */

const Auth = (function () {

  const SESSION_KEY = 'ipl_session_v2';

  // ── Get saved session ────────────────────────────────────────────────────
  function getSession() {
    try {
      const raw = localStorage.getItem(SESSION_KEY);
      if (!raw) return null;
      const s = JSON.parse(raw);
      // Expire after 12 hours
      if (Date.now() - s.loginTime > 12 * 60 * 60 * 1000) {
        localStorage.removeItem(SESSION_KEY);
        return null;
      }
      return s;
    } catch (e) { return null; }
  }

  function saveSession(user) {
    localStorage.setItem(SESSION_KEY, JSON.stringify({
      ...user, loginTime: Date.now()
    }));
  }

  function clearSession() {
    localStorage.removeItem(SESSION_KEY);
  }

  // ── Request access (Step 1) ───────────────────────────────────────────────
  async function requestAccess(empId, name) {
    const id = empId.trim().toUpperCase();
    if (!id || !name.trim()) throw new Error('Employee ID এবং নাম দিন।');

    // Check if already approved
    const userDoc = await db.collection('users').doc(id).get();
    if (userDoc.exists) {
      const data = userDoc.data();
      if (data.status === 'approved' && data.otp) {
        return { status: 'already_approved', empId: id };
      }
      if (data.status === 'revoked') {
        throw new Error('আপনার access revoke করা হয়েছে। Admin এর সাথে যোগাযোগ করুন।');
      }
    }

    // Save access request
    await db.collection('users').doc(id).set({
      empId: id,
      name: name.trim(),
      status: 'pending',
      requestedAt: firebase.firestore.FieldValue.serverTimestamp(),
      isAdmin: false
    }, { merge: true });

    return { status: 'pending', empId: id };
  }

  // ── Verify OTP (Step 2) ───────────────────────────────────────────────────
  async function verifyOtp(empId, otp) {
    const id = empId.trim().toUpperCase();
    const doc = await db.collection('users').doc(id).get();

    if (!doc.exists) throw new Error('User পাওয়া যায়নি।');
    const data = doc.data();

    if (data.status === 'revoked') throw new Error('Access revoke করা হয়েছে।');
    if (data.status === 'pending') throw new Error('Admin এখনো approve করেননি। অপেক্ষা করুন।');
    if (data.status !== 'approved') throw new Error('Access approved হয়নি।');

    if (String(data.otp) !== String(otp).trim()) {
      throw new Error('OTP ভুল। আবার চেষ্টা করুন।');
    }

    // OTP valid - create session
    const user = {
      empId: id,
      name: data.name,
      isAdmin: data.isAdmin || false
    };
    saveSession(user);

    // Update last login
    await db.collection('users').doc(id).update({
      lastLogin: firebase.firestore.FieldValue.serverTimestamp(),
      status: 'approved'
    });

    return user;
  }

  // ── Admin login (direct, no OTP) ──────────────────────────────────────────
  async function adminLogin(empId, name) {
    const id = empId.trim().toUpperCase();
    if (id !== ADMIN_EMP_ID) throw new Error('Admin ID ভুল।');

    // Ensure admin exists in Firestore
    await db.collection('users').doc(id).set({
      empId: id, name: name.trim(),
      status: 'approved', isAdmin: true,
      lastLogin: firebase.firestore.FieldValue.serverTimestamp()
    }, { merge: true });

    const user = { empId: id, name: name.trim(), isAdmin: true };
    saveSession(user);
    return user;
  }

  // ── Logout ────────────────────────────────────────────────────────────────
  async function logout(empId) {
    clearSession();
    if (db && empId) {
      await db.collection('users').doc(empId).update({
        status: 'approved', // keep approved, just mark offline
        lastSeen: firebase.firestore.FieldValue.serverTimestamp()
      }).catch(() => {});
    }
  }

  // ── Admin: Generate OTP for user ──────────────────────────────────────────
  async function approveUser(empId) {
    const otp = Math.floor(100000 + Math.random() * 900000); // 6-digit
    await db.collection('users').doc(empId).update({
      status: 'approved',
      otp: otp,
      approvedAt: firebase.firestore.FieldValue.serverTimestamp()
    });
    return otp;
  }

  // ── Admin: Revoke user ────────────────────────────────────────────────────
  async function revokeUser(empId) {
    await db.collection('users').doc(empId).update({
      status: 'revoked',
      otp: firebase.firestore.FieldValue.delete(),
      revokedAt: firebase.firestore.FieldValue.serverTimestamp()
    });
  }

  // ── Admin: Reset OTP ──────────────────────────────────────────────────────
  async function resetOtp(empId) {
    const otp = Math.floor(100000 + Math.random() * 900000);
    await db.collection('users').doc(empId).update({
      otp: otp,
      status: 'approved',
      otpResetAt: firebase.firestore.FieldValue.serverTimestamp()
    });
    return otp;
  }

  return { getSession, requestAccess, verifyOtp, adminLogin, logout, approveUser, revokeUser, resetOtp };
})();
