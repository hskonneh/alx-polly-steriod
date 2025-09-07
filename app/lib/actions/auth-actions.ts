'use server';

import { createClient } from '@/lib/supabase/server';
import { LoginFormData, RegisterFormData } from '../types';

// Basic in-memory rate limiter for login attempts
const loginAttempts = new Map<string, { count: number; lastAttempt: number }>();
const MAX_LOGIN_ATTEMPTS = 5;
const LOCKOUT_TIME_MS = 5 * 60 * 1000; // 5 minutes

export async function login(data: LoginFormData) {
  const supabase = await createClient();

  const userAttempts = loginAttempts.get(data.email);
  const now = Date.now();

  if (userAttempts && userAttempts.count >= MAX_LOGIN_ATTEMPTS && (now - userAttempts.lastAttempt < LOCKOUT_TIME_MS)) {
    return { error: 'Too many failed login attempts. Please try again after some time.' };
  }

  try {
    const { error } = await supabase.auth.signInWithPassword({
      email: data.email,
      password: data.password,
    });

    if (error) {
      console.error('Login error:', error.message); // Log detailed error
      // Increment attempt count on failure
      loginAttempts.set(data.email, {
        count: (userAttempts?.count || 0) + 1,
        lastAttempt: now,
      });
      return { error: 'Invalid credentials or an unexpected error occurred.' }; // Generic error for client
    }

    // On successful login, reset attempts for this email
    loginAttempts.delete(data.email);
    return { error: null };
  } catch (e) {
    console.error('Login exception:', e); // Log unexpected exceptions
    return { error: 'An unexpected error occurred during login.' };
  }
}

export async function register(data: RegisterFormData) {
  const supabase = await createClient();

  // Server-side input validation
  if (!data.email || !/\S+@\S+\.\S+/.test(data.email)) {
    return { error: 'Please provide a valid email address.' };
  }
  if (!data.password || data.password.length < 6) {
    return { error: 'Password must be at least 6 characters long.' };
  }
  if (data.password !== data.confirmPassword) {
    return { error: 'Passwords do not match.' };
  }

  try {
    const { error } = await supabase.auth.signUp({
      email: data.email,
      password: data.password,
      options: {
        data: {
          name: data.name,
        },
      },
    });

    if (error) {
      console.error('Registration error:', error.message); // Log detailed error
      return { error: 'Registration failed. Please try again or use a different email.' }; // Generic error for client
    }

    // Success: no error
    return { error: null };
  } catch (e) {
    console.error('Registration exception:', e); // Log unexpected exceptions
    return { error: 'An unexpected error occurred during registration.' };
  }
}

export async function logout() {
  const supabase = await createClient();
  try {
    const { error } = await supabase.auth.signOut();
    if (error) {
      console.error('Logout error:', error.message); // Log detailed error
      return { error: 'Failed to log out.' }; // Generic error for client
    }
    return { error: null };
  } catch (e) {
    console.error('Logout exception:', e); // Log unexpected exceptions
    return { error: 'An unexpected error occurred during logout.' };
  }
}

export async function getCurrentUser() {
  const supabase = await createClient();
  try {
    const { data } = await supabase.auth.getUser();
    return data.user;
  } catch (e) {
    console.error('getCurrentUser exception:', e);
    return null; // Return null on error
  }
}

export async function getSession() {
  const supabase = await createClient();
  try {
    const { data } = await supabase.auth.getSession();
    return data.session;
  } catch (e) {
    console.error('getSession exception:', e);
    return null; // Return null on error
  }
}
