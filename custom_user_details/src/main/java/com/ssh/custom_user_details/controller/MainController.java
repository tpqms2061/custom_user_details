package com.ssh.custom_user_details.controller;

import com.ssh.custom_user_details.dto.UserRegistrationDto;
import com.ssh.custom_user_details.model.User;
import com.ssh.custom_user_details.security.CustomUserDetails;
import com.ssh.custom_user_details.service.UserService;
import jakarta.validation.Valid;
import lombok.Getter;
import lombok.RequiredArgsConstructor;
import lombok.Value;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@Controller
@RequiredArgsConstructor
@Slf4j
public class MainController {

    private final UserService userService;


    /**
     * 홈 페이지
     */
    @GetMapping("/")
    public String home(Model model, Authentication authentication) {
        if (authentication != null & authentication.isAuthenticated()) {
            model.addAttribute("username", authentication.getName());
            model.addAttribute("authorities", authentication.getAuthorities());
        }
        return "home";
    }
    /**
     * 로그인 페이지
     */
    @GetMapping("/login")
    public String loging() {
        return "login";
    }

    /**
     * 회원가입 페이지
     */
    @GetMapping("/register")
    public String register(Model model) {
        model.addAttribute("userRegistrationDto", new UserRegistrationDto());
        return "register";

    }
//RedirectAttributes : 리다이렉트가 성공했을때 같이 보내주는 값이 있을때 사용

    /**
     * 회원가입 처리
     */
    @PostMapping("/register")
    public String registerUser(
            @Valid UserRegistrationDto registrationDto,
            BindingResult bindingResult,
            RedirectAttributes redirectAttributes) {
        if (bindingResult.hasErrors()) {
            return "register";
        }

        try {
            User user = userService.registerUser(registrationDto);

            redirectAttributes.addFlashAttribute("message", "회원가입이 완료되었습니다. 로그인해주세요.");
            return "redirect:/login";
        } catch (IllegalArgumentException e) {
            log.warn("❌ 회원가입 실패: {}", e.getMessage());
            bindingResult.rejectValue("username", "error.userRegistrationDto", e.getMessage());
            return "register";
        }
    }

    /**
     * 대시보드 (로그인 후 메인 페이지)
     */


/*@AuthenticationPrincipal : 현제 로그인한 사용자 정보를 가져오는것
 Authentication auth = SecurityContextHolder.getContext().getAuthentication();이런 과정 생략가능*/
    @GetMapping("/dashboard")
    public String dashboard(Model model, @AuthenticationPrincipal CustomUserDetails userDetails) {
        model.addAttribute("user", userDetails.getUser());
        model.addAttribute("username", userDetails.getUsername());
        model.addAttribute("email", userDetails.getEmail());
        model.addAttribute("fullName", userDetails.getFullName());
        model.addAttribute("authorities", userDetails.getAuthorities());

        // 마지막 로그인 시간 업데이트
        userService.updateLastLoginTime(userDetails.getUsername());

        return "dashboard";
    }


}

