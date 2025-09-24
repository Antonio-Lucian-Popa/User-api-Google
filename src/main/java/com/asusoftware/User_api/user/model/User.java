package com.asusoftware.User_api.user.model;

import jakarta.persistence.*;
import lombok.*;
import org.hibernate.annotations.UuidGenerator;

import java.time.Instant;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;

@Entity
@Table(name = "app_user",
        indexes = {
                @Index(name = "idx_app_user_email", columnList = "email")
        })
@Getter @Setter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class User {

    @Id
    @GeneratedValue
    @UuidGenerator
    @Column(columnDefinition = "uuid")
    private UUID id;

    @Column(nullable = false, unique = true)
    private String email;

    @Column(name = "email_verified", nullable = false)
    private boolean emailVerified = false;

    @Column(name = "password_hash")
    private String passwordHash;              // NULL dacă userul e doar Google

    @Column(name = "display_name")
    private String displayName;

    @Column(name = "avatar_url")
    private String avatarUrl;

    @Column(name = "google_sub", unique = true)
    private String googleSub;                 // sub din Google ID Token (poate fi NULL)

    @Column(name = "token_version", nullable = false)
    private int tokenVersion = 0;             // pentru invalidare globală a JWT-urilor

    @Column(name = "email_verification_version", nullable = false)
    private int emailVerificationVersion = 0; // invalidezi linkuri vechi de verify

    @Column(name = "reset_version", nullable = false)
    private int resetVersion = 0;             // invalidezi linkuri vechi de reset

    @Column(name = "created_at", nullable = false)
    private Instant createdAt = Instant.now();

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt = Instant.now();

    // Many-to-many prin tabela user_role (user_id, role_code)
    @ManyToMany(fetch = FetchType.LAZY)
    @JoinTable(
            name = "user_role",
            joinColumns = @JoinColumn(name = "user_id", referencedColumnName = "id"),
            inverseJoinColumns = @JoinColumn(name = "role_code", referencedColumnName = "code")
    )
    @Builder.Default
    private Set<Role> roles = new HashSet<>();

    /* Conveniență */
    public void addRole(Role role) {
        if (roles == null) roles = new HashSet<>();
        roles.add(role);
    }
    public void removeRole(Role role) {
        if (roles != null) roles.remove(role);
    }

    /* Dacă vrei să te sincronizezi cu triggerul DB pentru updated_at */
    @PrePersist
    public void prePersist() {
        if (createdAt == null) createdAt = Instant.now();
        if (updatedAt == null) updatedAt = Instant.now();
    }

    @PreUpdate
    public void preUpdate() {
        updatedAt = Instant.now();
    }
}

