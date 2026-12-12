/**
 * Cloud Function: quản trị viên đặt lại mật khẩu cho một tài khoản.
 * - Chỉ tài khoản có perms/{email}.admin == true mới gọi được.
 * - Mật khẩu mới = chính email đăng nhập của người đó.
 * - Đánh dấu perms/{email}.mustChangePw = true → lần đăng nhập tới bắt buộc đổi mật khẩu.
 * - Thu hồi phiên đăng nhập cũ của người đó (các máy đang mở sẽ phải đăng nhập lại).
 */
const { onCall, HttpsError } = require('firebase-functions/v2/https');
const admin = require('firebase-admin');

admin.initializeApp();

exports.adminResetPassword = onCall({ region: 'asia-southeast1' }, async (req) => {
  if (!req.auth) throw new HttpsError('unauthenticated', 'Chưa đăng nhập.');
  const caller = String(req.auth.token.email || '').toLowerCase();
  const db = admin.firestore();

  const callerPerm = await db.collection('perms').doc(caller).get();
  if (!callerPerm.exists || !callerPerm.data().admin) {
    throw new HttpsError('permission-denied', 'Chỉ quản trị viên mới được đặt lại mật khẩu.');
  }

  const email = String((req.data && req.data.email) || '').trim().toLowerCase();
  if (!email || !email.includes('@')) throw new HttpsError('invalid-argument', 'Email không hợp lệ.');
  if (email === caller) throw new HttpsError('failed-precondition', 'Không tự đặt lại mật khẩu của chính mình — hãy dùng nút Đổi mật khẩu.');

  let user;
  try {
    user = await admin.auth().getUserByEmail(email);
  } catch (e) {
    throw new HttpsError('not-found', 'Email này chưa có tài khoản đăng nhập.');
  }

  await admin.auth().updateUser(user.uid, { password: email });
  await admin.auth().revokeRefreshTokens(user.uid);
  await db.collection('perms').doc(email).set(
    { mustChangePw: true, pwResetAt: Date.now(), pwResetBy: caller },
    { merge: true }
  );
  return { ok: true };
});
