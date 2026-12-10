require("dotenv").config();
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const Permission = require("./models/Permission");
const Role = require("./models/Role");
const User = require("./models/User");
const permissions = require("./routes/permissions");

const PERMISSIONS = [
    ["users:read", "Xem danh sách và chi tiết người dùng"],
    ["users:create", "Tạo người dùng"],
    ["users:update", "Sửa thông tin, khóa/mở khóa người dùng"],
    ["users:delete", "Xóa người dùng"],
    ["users:suspend", "Tạm đình chỉ và gỡ đình chỉ người dùng"], // <-- THÊM MỚI
    ["roles:read", "Xem role và quyền của role"],
    ["roles:create", "Tạo role"],
    ["roles:update", "Sửa role, thay bộ quyền của role"],
    ["roles:delete", "Xóa role"],
    ["roles:assign", "Gán / gỡ role cho người dùng"],
    ["permissions:read", "Xem danh mục quyền"],
].map(([code, description]) => ({ code, resource: code.split(":")[0], action: code.split(":")[1], description }));

const ROLES = [
    { code: "super-admin", name: "Quản trị viên tối cao", isSystem: true, permissions: PERMISSIONS.map((p) => p.code) },
    // TODO: user-manager, auditor, member theo ma trận ở mục II.1.5
    {
        code: "user-manager", name: "quản lý người dùng", isSystem: true, permissions: [
            "users:read",
            "users:create",
            "users:update",
            "roles:assign",
            "roles:read",
            "permissions:read",
            "users:suspend"
        ]
    },
    {
        code: "auditor", name: "Kiểm toán viên", isSystem: true, permissions: [
            "users:read",
            "roles:read",
            "permissions:read"
        ]
    },
    { code: "member", name: "Thành viên", isSystem: true, permissions: [] },
    {
        code: "hr-staff", name: "Nhân sự", isSystem: false, permissions: [
            "users:read",
            "users:create",
            "users:update",
            "roles:read",
            "roles:assign",
            "permissions:read"
        ]
    }
];
// TODO: dữ liệu THẬT theo yêu cầu "Dữ liệu tối thiểu" (mục 1.11)
const USERS = [
    { email: "tuan.pa2416637@sis.hust.edu.vn", fullName: "Phạm Anh Tuấn", phone: "+84345868404", password: "Admin@2026", roles: ["super-admin"] },
    { email: "huy.vx2416518@sis.hust.edu.vn", fullName: "Vũ Xuân Huy", phone: "+84123456789", password: "Admin@2026", roles: ["user-manager"] },
    { email: "thinh.tq2416617@sis.hust.edu.vn", fullName: "Tô Quang Thịnh", phone: "+84987654321", password: "Admin@2026", roles: ["auditor"] },
    { email: "duong.nh235310@sis.hust.edu.vn", fullName: "Nguyễn Hoàng Dương", phone: "+84123000666", password: "Member@2026", roles: ["member"] },
    { email: "tien.kv2416618@sis.hust.edu.vn", fullName: "Kim Việt Tiến", phone: "+84363636360", password: "Member@2026", roles: ["hr-staff"] },
];

(async () => {
    await mongoose.connect(process.env.MONGODB_URI);
    await Promise.all([Permission.deleteMany({}), Role.deleteMany({}), User.deleteMany({})]);
    await Promise.all([Permission.init(), Role.init(), User.init()]); // tạo unique index
    await Permission.insertMany(PERMISSIONS);
    const roles = await Role.insertMany(ROLES);
    const roleId = Object.fromEntries(roles.map((r) => [r.code, r._id]));
    for (const u of USERS) {
        await User.create({
            email: u.email, fullName: u.fullName, phone: u.phone ?? null,
            passwordHash: await bcrypt.hash(u.password, 10),
            roles: u.roles.map((code) => roleId[code]),
        });
    }
    console.log(`Đã tạo ${PERMISSIONS.length} quyền, ${roles.length} role, ${USERS.length} người dùng.`);
    await mongoose.disconnect();
})();