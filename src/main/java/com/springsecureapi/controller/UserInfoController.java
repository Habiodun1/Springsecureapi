package com.springsecureapi.controller;

import com.springsecureapi.exceptions.ValidationException;
import com.springsecureapi.model.UserInfo;
import com.springsecureapi.repository.UserInfoRepository;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/user")
@Tag(name = "User", description = "User management APIs")
public class UserInfoController {

    private final UserInfoRepository userInfoRepository;

    public UserInfoController(UserInfoRepository userInfoRepository) {
        this.userInfoRepository = userInfoRepository;
    }

    @PostMapping
    @Operation(summary = "Register a new user", description = "Creates a new user in the database")
    public ResponseEntity<UserInfo> createUser(@RequestBody UserInfo userInfo) {

        if (userInfoRepository.existsByUsername(userInfo.getUsername())) {
            throw new ValidationException("Username already exists");
        }

        // Encode password before saving
        String encodedPassword = new BCryptPasswordEncoder().encode(userInfo.getPassword());
        userInfo.setPassword(encodedPassword);

        UserInfo savedUser = userInfoRepository.save(userInfo);

        return ResponseEntity.ok(savedUser);
    }
}
