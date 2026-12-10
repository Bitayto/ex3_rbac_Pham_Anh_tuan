const mongoose = require("mongoose");

const suspensionSchema = new mongoose.Schema(
    {
        startAt: { type: Date, required: true, default: Date.now },
        endAt: { type: Date, required: true },
        reason: { type: String, required: true, trim: true },
        suspendedBy: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
        liftedAt: { type: Date, default: null },
        liftedBy: { type: mongoose.Schema.Types.ObjectId, ref: "User", default: null },
        liftReason: { type: String, default: null, trim: true },
    },
    { timestamps: true }
);

const userSchema = new mongoose.Schema(
    {
        email: { type: String, required: true, unique: true, lowercase: true, trim: true },
        fullName: { type: String, required: true, trim: true },
        phone: { type: String, default: null },
        passwordHash: { type: String, required: true, select: false },
        status: { type: String, enum: ["active", "locked", "deleted"], default: "active" },
        roles: [{ type: mongoose.Schema.Types.ObjectId, ref: "Role" }],
        lastLoginAt: { type: Date, default: null },
        suspensions: { type: [suspensionSchema], default: [] },
    },
    { timestamps: true }
);

// Helper tìm bản ghi đình chỉ đang có hiệu lực tại thời điểm kiểm tra
userSchema.methods.getActiveSuspension = function (now = new Date()) {
    return (this.suspensions || []).find(
        (s) => !s.liftedAt && s.startAt <= now && s.endAt > now
    ) || null;
};

module.exports = mongoose.model("User", userSchema);