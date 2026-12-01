package org.joychou.config;

import org.joychou.security.CustomCorsProcessor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.web.WebMvcRegistrationsAdapter;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.CorsRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurerAdapter;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

import java.util.ArrayList;
import java.util.List;

@Configuration
public class CustomCorsConfig extends WebMvcRegistrationsAdapter {

    /**
     * Exact-match trusted origins from application.properties (joychou.security.cors.allowed.origins).
     */
    @Value("${joychou.security.cors.allowed.origins:}")
    private String[] allowedOrigins;

    /**
     * 设置cors origin白名单。区分http和https，并且默认不会拦截同域请求。
     */
    @Bean
    public WebMvcConfigurer corsConfigurer() {
        return new WebMvcConfigurerAdapter() {
            @Override
            public void addCorsMappings(CorsRegistry registry) {
                // 只允许配置的白名单origin(精确匹配)，不允许通配符，因为同时开启了allowCredentials
                List<String> trusted = new ArrayList<String>();
                if (allowedOrigins != null) {
                    for (String o : allowedOrigins) {
                        String t = o == null ? "" : o.trim();
                        if (!t.isEmpty() && !"*".equals(t) && !"null".equals(t)) {
                            trusted.add(t);
                        }
                    }
                }
                registry.addMapping("/cors/sec/webMvcConfigurer") // /**表示所有路由path
                        .allowedOrigins(trusted.toArray(new String[0]))
                        .allowedMethods("GET", "POST")
                        .allowCredentials(true);
            }
        };
    }


    @Override
    public RequestMappingHandlerMapping getRequestMappingHandlerMapping() {
        return new CustomRequestMappingHandlerMapping();
    }


    /**
     * 自定义Cors处理器，重写了checkOrigin
     * 自定义校验origin，支持一级域名校验 && 多级域名
     */
    private static class CustomRequestMappingHandlerMapping extends RequestMappingHandlerMapping {
        private CustomRequestMappingHandlerMapping() {
            setCorsProcessor(new CustomCorsProcessor());
        }
    }
}
