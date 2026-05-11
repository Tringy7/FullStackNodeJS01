require("dotenv").config();
const User = require("../models/user");
const bcrypt = require('bcrypt');
const jwt = require("jsonwebtoken");
const saltRounds = 10;

const createUserService = async (name, email, password) => {
    try {
        //check user exist
        const user = await User.findOne({ email });
        if (user) {
            console.log(`>>> user exist, chọn 1 email khác: ${email}`);
            return null;
        }

        //hash user password
        const hashPassword = await bcrypt.hash(password, saltRounds);
        //save user to database
        let result = await User.create({
            name: name,
            email: email,
            password: hashPassword,
            role: "User"
        })
        return result;

    } catch (error) {
        console.log(error);
        return null;
    }
}

const loginService = async (email, password) => {

    try {

        // tìm user theo email
        const user = await User.findOne({ email });

        // không tìm thấy user
        if (!user) {
            return {
                EC: 1,
                EM: "Email/Password không hợp lệ"
            };
        }

        // so sánh password
        const isMatchPassword = await bcrypt.compare(
            password,
            user.password
        );

        // password sai
        if (!isMatchPassword) {
            return {
                EC: 2,
                EM: "Email/Password không hợp lệ"
            };
        }

        // tạo payload JWT
        const payload = {
            id: user._id,
            email: user.email,
            name: user.name,
            role: user.role
        };

        // tạo access token
        const access_token = jwt.sign(
            payload,
            process.env.JWT_SECRET,
            {
                expiresIn: process.env.JWT_EXPIRE
            }
        );

        return {
            EC: 0,
            EM: "Login success",
            access_token,
            user: {
                id: user._id,
                email: user.email,
                name: user.name,
                role: user.role
            }
        };

    } catch (error) {

        console.log(error);

        return {
            EC: -1,
            EM: "Server error"
        };
    }
};

const getUserService = async () => {
    try {

        let result = await User.find({}).select("-password");
        return result;

    } catch (error) {
        console.log(error);
        return null;
    }
}

module.exports = {
    createUserService, loginService, getUserService
}