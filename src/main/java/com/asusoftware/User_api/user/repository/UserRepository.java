package com.asusoftware.User_api.user.repository;

import com.asusoftware.User_api.user.model.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.Optional;
import java.util.UUID;

@Repository
public interface UserRepository extends JpaRepository<User, UUID> {
    // Caută user după email (case-insensitive)
    Optional<User> findByEmailIgnoreCase(String email);

    boolean existsByEmailIgnoreCase(String email);

    // Caută user după Google sub
    Optional<User> findByGoogleSub(String googleSub);
}
