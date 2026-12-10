const express = require("express");
const bcrypt = require("bcryptjs");
const User = require("../models/User");
const Role = require("../models/Role");
const { authenticate, requirePermission } = require("../middleware/auth");
const { missingPermissions, isLastSuperAdmin } = require("../utils/rbac");
const { fail, detail, notAllowedFields, isObjectId, parsePaging, parseSort,
    escapeRegex, pageMeta, userView, roleSummary } = require("../utils/http");

const router = express.Router();
router.use(authenticate); // mọi endpoint dưới đây đều cần đăng nhập

// Middleware nạp user theo :userId (bỏ qua user đã xóa mềm)
async function loadUser(req, res, next) {
    const { userId } = req.params;
    const user = isObjectId(userId)
        ? await User.findOne({ _id: userId, status: { $ne: "deleted" } }).populate("roles")
        : null;
    if (!user) return fail(res, 404, "USER_NOT_FOUND", "Không tìm thấy người dùng.");
    req.target = user;
    next();
}
// TODO: loadRole tương tự, trả 404 ROLE_NOT_FOUND
async function loadRole(req, res, next) {
    const { roleId } = req.params;
    const role = isObjectId(roleId)
        ? await Role.findById(roleId)
        : null;
    if (!role) return fail(res, 404, "ROLE_NOT_FOUND", "Không tìm thấy vai trò.");
    req.role = role;
    next();
}

//2.3
router.get("/", requirePermission("users:read"), async (req, res) => {
    const q = req.query;
    const details = [];
    const { page, limit } = parsePaging(q, details);
    const sort = parseSort(q.sort || "-createdAt", ["fullName", "email", "createdAt", "lastLoginAt"], details);
    if (q.status && !["active", "locked"].includes(q.status)) details.push(detail("status", "INVALID_VALUE", "status phải là active hoặc locked."));

    // TODO: kiểm tra roleId (ObjectId hợp lệ) và q (tối thiểu 2 ký tự)
    if (q.roleId && !isObjectId(q.roleId))
        details.push(detail("roleId", "INVALID_VALUE", "roleId không hợp lệ."));
    if (q.q && String(q.q).trim().length < 2)
        details.push(detail("q", "INVALID_VALUE", "Từ khóa tìm kiếm phải có ít nhất 2 ký tự."));
    if (details.length) return fail(res, 400, "INVALID_QUERY_PARAMETER", "Tham số truy vấn không hợp lệ.", details);
    const filter = { status: q.status || { $ne: "deleted" } };

    if (q.roleId) filter.roles = q.roleId; // mảng chứa phần tử roleId
    if (q.q) {
        const re = { $regex: escapeRegex(String(q.q).trim()), $options: "i" };
        filter.$or = [{ fullName: re }, { email: re }];
    }
    const [items, totalItems] = await Promise.all([
        User.find(filter).sort({ ...sort, _id: 1 }).skip((page - 1) * limit).limit(limit).populate("roles"),
        User.countDocuments(filter),
    ]);
    res.json({
        data: items.map(userView), meta: pageMeta(page, limit, totalItems)
    });
});
const PASSWORD_RE = /^(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$/;
//2.4
router.post("/", requirePermission("users:create"), async (req, res) => {
    const body = req.body || {};

    // 1. Allow-list: chỉ nhận các trường này
    const details = notAllowedFields(body, ["email", "fullName", "phone", "password", "roleIds"]);
    if (!body.password) details.push(detail("password", "REQUIRED", "Mật khẩu không được để trống."));
    else if (!PASSWORD_RE.test(body.password)) details.push(detail("password", "WEAK_PASSWORD", "Mật khẩu tối thiểu 8 ký tự, có chữ hoa, chữ số và ký tự đặc biệt."));
    // TODO: roleIds (nếu có) phải là mảng ObjectId hợp lệ
    if (body.roleIds !== undefined && (!Array.isArray(body.roleIds) || body.roleIds.some((id) => !isObjectId(id))))
        details.push(detail("roleIds", "INVALID_VALUE", "roleIds không hợp lệ."));
    if (details.length) return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);

    // 2. Vai trò: có roleIds -> cần roles:assign, mọi role phải tồn tại, không vượt quyền người gọi
    let roles = [];
    const roleIds = [...new Set(body.roleIds || [])];
    if (roleIds.length) {
        if (!req.permissions.has("roles:assign")) return fail(res, 403, "FORBIDDEN", "Gán role khi tạo người dùng cần quyền roles:assign.");
        roles = await Role.find({ _id: { $in: roleIds } });
        if (roles.length !== roleIds.length) return fail(res, 400, "ROLE_NOT_FOUND", "Có role không tồn tại trong roleIds.");
        // TODO: dùng missingPermissions(...) -> 403 PRIVILEGE_ESCALATION
        const missing = missingPermissions(roles.flatMap((r) => r.permissions), req.permissions);
        if (missing.length) return fail(res, 403, "PRIVILEGE_ESCALATION", `Bạn không có quyền gán role này (cần: ${missing.join(", ")}).`);
    } else {
        roles = await Role.find({ code: "member" }); // mặc định
    }

    // 3. Email trùng -> 409 (kiểm tra trước để trả lỗi rõ ràng; unique index là lưới an toàn)
    if (body.email && (await User.exists({ email: String(body.email).trim().toLowerCase() })))
        return fail(res, 409, "EMAIL_ALREADY_EXISTS", "Email đã được sử dụng.");

    // 4. Tạo – lỗi validation của schema được error handler chuyển thành 400
    const user = await User.create({
        email: body.email,
        fullName: body.fullName,
        phone: body.phone ?? null,
        passwordHash: await bcrypt.hash(body.password, 10),
        roles: roles.map((r) => r._id),
    });
    await user.populate("roles");
    res.status(201).location(`${req.baseUrl}/${user._id}`).json(userView(user));
});
router.get("/:userId", requirePermission("users:read"), loadUser, (req, res) => res.json(userView(req.target)));
router.patch("/:userId", requirePermission("users:update"), loadUser, async (req, res) => { /* 2.5 */
    const user = req.target;
    //1. Allow-list: chỉ nhận các trường này
    const body = req.body || {};
    const details = notAllowedFields(body, ["fullName", "phone", "email", "status"]);

    // 2. Check status
    if (body.status !== undefined && !["active", "locked"].includes(body.status)) {
        details.push(detail("status", "INVALID_VALUE", "status phải là active hoặc locked."));
    }
    if (details.length) {
        return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
    }
    //3. chuyen sang locked chinh minh
    if (body.status === "locked") {
        if (String(req.target._id) === String(req.user._id)) return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Bạn không thể tự khóa chính mình.");
        if (await isLastSuperAdmin(req.target)) return fail(res, 409, "LAST_SUPER_ADMIN", "Không thể khóa tài khoản super-admin cuối cùng.");
    }
    //4 doi sang email da co
    if (body.email != undefined) {
        if (await User.exists({ email: String(body.email).trim().toLowerCase(), _id: { $ne: req.target._id } }))
            return fail(res, 409, "EMAIL_ALREADY_EXISTS", "Email đã được sử dụng.");
    }
    //5. chi gan cac truong co trong body
    for (const k of ["fullName", "phone", "email", "status"]) {
        if (k in body) user[k] = body[k];
    }
    await user.save();
    res.json(userView(user))
});
router.delete("/:userId", requirePermission("users:delete"), loadUser, async (req, res) => { /* 2.6 */
    //1. xoa super-admin cuoi cung
    if (await isLastSuperAdmin(req.target)) return fail(res, 409, "LAST_SUPER_ADMIN", "Không thể xóa tài khoản super-admin cuối cùng.");
    //2. xoa chinh minh
    if (String(req.target._id) === String(req.user._id)) return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Bạn không thể tự xóa chính mình.");
    //3. xoa mem
    req.target.status = "deleted";
    await req.target.save();
    res.status(204).end();
});
router.get("/:userId/roles", requirePermission("users:read"), loadUser, (req, res) => { /* TODO */
    const data = (req.target.roles || []).filter((r) => r && r.code).map(roleSummary);
    res.json({
        data,
        meta: { totalItems: data.length },
    });
});
router.put("/:userId/roles/:roleId", requirePermission("roles:assign"), loadUser, loadRole, async (req, res) => { /* 2.7 */
    const missing = missingPermissions(req.role.permissions, req.permissions);
    if (missing.length)
        return fail(res, 403, "PRIVILEGE_ESCALATION", `Không thể gán role '${req.role.code}' vì bạn không có quyền: ${missing.join(", ")}.`);
    if (String(req.target._id) === String(req.user._id))
        return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Bạn không thể tự gán vai trò cho chính mình.");
    if (req.target.status === "locked")
        return fail(res, 409, "USER_LOCKED", "Không thể gán vai trò cho tài khoản đang bị khóa.");
    await User.updateOne({ _id: req.target._id }, {
        $addToSet: {
            roles: req.role._id
        }
    }); // không tạo bản trùng
    res.status(204).end();
});
router.delete("/:userId/roles/:roleId", requirePermission("roles:assign"), loadUser, loadRole, async (req, res) => { /* 2.7 */
    //1. chan tu go
    if (String(req.target._id) === String(req.user._id)) return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Bạn không thể tự gỡ role chính mình");
    //2. chong leo thang
    const missing = missingPermissions(req.role.permissions, req.permissions);
    if (missing.length)
        return fail(res, 403, "PRIVILEGE_ESCALATION", `Không thể gỡ role '${req.role.code}' vì bạn không có quyền: ${missing.join(", ")}.`);
    //3. chan tu go super-admin cuoi cung
    if (req.role.code === "super-admin" && (await isLastSuperAdmin(req.target))) return fail(res, 409, "LAST_SUPER_ADMIN", "Không thể gỡ role super-admin khỏi tài khoản super-admin cuối cùng.");
    await User.updateOne({ _id: req.target._id }, {
        $pull: { roles: req.role._id }
    })
    res.status(204).end();
});

// --- 1. POST /users/:userId/suspensions — Tạo lệnh tạm đình chỉ ---
router.post("/:userId/suspensions", requirePermission("users:suspend"), loadUser, async (req, res) => {
    const body = req.body || {};
    const details = notAllowedFields(body, ["startAt", "endAt", "reason"]);

    const now = new Date();
    const startAt = body.startAt ? new Date(body.startAt) : now;
    const endAt = body.endAt ? new Date(body.endAt) : null;
    const reason = typeof body.reason === "string" ? body.reason.trim() : "";

    if (!reason || reason.length < 3) {
        details.push(detail("reason", "REQUIRED", "Lý do tạm đình chỉ là bắt buộc (tối thiểu 3 ký tự)."));
    }
    if (Number.isNaN(startAt.getTime())) {
        details.push(detail("startAt", "INVALID_VALUE", "Thời điểm bắt đầu không hợp lệ."));
    }
    if (!endAt || Number.isNaN(endAt.getTime())) {
        details.push(detail("endAt", "REQUIRED", "Thời điểm kết thúc là bắt buộc và phải đúng định dạng ISO Date."));
    } else if (!Number.isNaN(startAt.getTime()) && endAt <= startAt) {
        details.push(detail("endAt", "INVALID_RANGE", "Thời điểm kết thúc phải sau thời điểm bắt đầu."));
    } else if (endAt <= now) {
        details.push(detail("endAt", "INVALID_RANGE", "Thời điểm kết thúc phải ở trong tương lai."));
    }

    if (details.length) {
        return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu tạm đình chỉ không hợp lệ.", details);
    }

    // Chống tự đình chỉ & bảo vệ super-admin cuối cùng
    if (String(req.target._id) === String(req.user._id)) {
        return fail(res, 403, "SELF_ACTION_FORBIDDEN", "Bạn không thể tự tạm đình chỉ chính mình.");
    }
    if (await isLastSuperAdmin(req.target)) {
        return fail(res, 409, "LAST_SUPER_ADMIN", "Không thể tạm đình chỉ tài khoản super-admin cuối cùng.");
    }

    // Kiểm tra xem có lệnh đình chỉ nào đang hiệu lực hoặc sắp có hiệu lực chưa kết thúc không
    const hasOngoing = (req.target.suspensions || []).some((s) => !s.liftedAt && s.endAt > now);
    if (hasOngoing) {
        return fail(res, 409, "ALREADY_SUSPENDED", "Người dùng này đang có lệnh tạm đình chỉ chưa kết thúc.");
    }

    req.target.suspensions.push({
        startAt,
        endAt,
        reason,
        suspendedBy: req.user._id,
    });
    await req.target.save();

    const created = req.target.suspensions[req.target.suspensions.length - 1];
    res.status(201).json({
        id: String(created._id),
        userId: String(req.target._id),
        startAt: created.startAt,
        endAt: created.endAt,
        reason: created.reason,
        suspendedBy: {
            id: String(req.user._id),
            fullName: req.user.fullName,
            email: req.user.email,
        },
        liftedAt: null,
        liftedBy: null,
    });
});

// --- 2. PATCH /users/:userId/suspensions/current/lift — Kết thúc đình chỉ sớm ---
router.patch("/:userId/suspensions/current/lift", requirePermission("users:suspend"), loadUser, async (req, res) => {
    const body = req.body || {};
    const details = notAllowedFields(body, ["liftReason"]);
    if (details.length) {
        return fail(res, 400, "VALIDATION_ERROR", "Dữ liệu đầu vào không hợp lệ.", details);
    }

    const now = new Date();
    // Tìm bản ghi đang hiệu lực hoặc đã lên lịch nhưng chưa hết hạn và chưa bị gỡ
    const current = (req.target.suspensions || []).find((s) => !s.liftedAt && s.endAt > now);
    if (!current) {
        return fail(res, 409, "NOT_SUSPENDED", "Người dùng hiện không ở trạng thái tạm đình chỉ.");
    }

    current.liftedAt = now;
    current.liftedBy = req.user._id;
    if (typeof body.liftReason === "string" && body.liftReason.trim()) {
        current.liftReason = body.liftReason.trim();
    }

    await req.target.save();

    res.json({
        id: String(current._id),
        userId: String(req.target._id),
        startAt: current.startAt,
        endAt: current.endAt,
        reason: current.reason,
        liftedAt: current.liftedAt,
        liftedBy: {
            id: String(req.user._id),
            fullName: req.user.fullName,
            email: req.user.email,
        },
        liftReason: current.liftReason,
    });
});

// --- 3. GET /users/:userId/suspensions — Xem lịch sử các lần đình chỉ ---
router.get("/:userId/suspensions", requirePermission("users:read"), loadUser, async (req, res) => {
    await req.target.populate([
        { path: "suspensions.suspendedBy", select: "fullName email" },
        { path: "suspensions.liftedBy", select: "fullName email" },
    ]);

    const now = new Date();
    const history = [...(req.target.suspensions || [])]
        .sort((a, b) => b.startAt - a.startAt)
        .map((s) => {
            let state = "expired"; // Đã hết hạn tự nhiên
            if (s.liftedAt) state = "lifted"; // Đã kết thúc sớm
            else if (s.startAt <= now && s.endAt > now) state = "active"; // Đang bị đình chỉ
            else if (s.startAt > now) state = "scheduled"; // Đã lên lịch

            return {
                id: String(s._id),
                state,
                startAt: s.startAt,
                endAt: s.endAt,
                reason: s.reason,
                suspendedBy: s.suspendedBy
                    ? { id: String(s.suspendedBy._id), fullName: s.suspendedBy.fullName, email: s.suspendedBy.email }
                    : null,
                liftedAt: s.liftedAt,
                liftedBy: s.liftedBy
                    ? { id: String(s.liftedBy._id), fullName: s.liftedBy.fullName, email: s.liftedBy.email }
                    : null,
                liftReason: s.liftReason,
                createdAt: s.createdAt,
            };
        });

    res.json({
        data: history,
        meta: { totalItems: history.length },
    });
});

module.exports = router;