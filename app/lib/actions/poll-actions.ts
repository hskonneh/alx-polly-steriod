npm install {package}npm install {package}"use server";

import { createClient } from "@/lib/supabase/server";
import { revalidatePath } from "next/cache";
import { filterXSS } from "xss"; // Import the XSS filter

// Define input length limits
const MAX_QUESTION_LENGTH = 255;
const MAX_OPTION_LENGTH = 100;
const MAX_OPTIONS_COUNT = 10; // Assuming a reasonable upper limit for options

// CREATE POLL
export async function createPoll(formData: FormData) {
  const supabase = await createClient();

  const question = formData.get("question") as string;
  const options = formData.getAll("options").filter(Boolean) as string[];

  if (!question || options.length < 2) {
    return { error: "Please provide a question and at least two options." };
  }

  // Input length validation
  if (question.length > MAX_QUESTION_LENGTH) {
    return { error: `Question cannot exceed ${MAX_QUESTION_LENGTH} characters.` };
  }
  if (options.length > MAX_OPTIONS_COUNT) {
    return { error: `A poll cannot have more than ${MAX_OPTIONS_COUNT} options.` };
  }
  for (const option of options) {
    if (option.length > MAX_OPTION_LENGTH) {
      return { error: `Each option cannot exceed ${MAX_OPTION_LENGTH} characters.` };
    }
  }

  // Get user from session
  const {
    data: { user },
    error: userError,
  } = await supabase.auth.getUser();
  if (userError) {
    console.error('createPoll user fetch error:', userError.message);
    return { error: "Authentication failed. Please log in again." };
  }
  if (!user) {
    return { error: "You must be logged in to create a poll." };
  }

  // Sanitize inputs to prevent XSS
  const sanitizedQuestion = filterXSS(question);
  const sanitizedOptions = options.map((option) => filterXSS(option));

  try {
    const { error } = await supabase.from("polls").insert([
      {
        user_id: user.id,
        question: sanitizedQuestion,
        options: sanitizedOptions,
      },
    ]);

    if (error) {
      console.error('createPoll database insert error:', error.message);
      return { error: "Failed to create poll. Please try again." };
    }

    revalidatePath("/polls");
    return { error: null };
  } catch (e) {
    console.error('createPoll exception:', e);
    return { error: "An unexpected error occurred while creating the poll." };
  }
}

// GET USER POLLS
export async function getUserPolls() {
  const supabase = await createClient();
  const {
    data: { user },
    error: userError,
  } = await supabase.auth.getUser();
  if (userError) {
    console.error('getUserPolls user fetch error:', userError.message);
    return { polls: [], error: "Authentication failed." };
  }
  if (!user) return { polls: [], error: "Not authenticated" };

  try {
    const { data, error } = await supabase
      .from("polls")
      .select("*")
      .eq("user_id", user.id)
      .order("created_at", { ascending: false });

    if (error) {
      console.error('getUserPolls database fetch error:', error.message);
      return { polls: [], error: "Failed to retrieve your polls." };
    }
    return { polls: data ?? [], error: null };
  } catch (e) {
    console.error('getUserPolls exception:', e);
    return { polls: [], error: "An unexpected error occurred while fetching polls." };
  }
}

// GET POLL BY ID
export async function getPollById(id: string) {
  const supabase = await createClient();
  try {
    const { data, error } = await supabase
      .from("polls")
      .select("*")
      .eq("id", id)
      .single();

    if (error) {
      console.error('getPollById database fetch error:', error.message);
      return { poll: null, error: "Poll not found or an error occurred." };
    }
    return { poll: data, error: null };
  } catch (e) {
    console.error('getPollById exception:', e);
    return { poll: null, error: "An unexpected error occurred while fetching the poll." };
  }
}

// SUBMIT VOTE
export async function submitVote(pollId: string, optionIndex: number) {
  const supabase = await createClient();
  const {
    data: { user },
    error: userAuthError,
  } = await supabase.auth.getUser();

  if (userAuthError) {
    console.error('submitVote user fetch error:', userAuthError.message);
    return { error: "Authentication failed. Please try again." };
  }

  try {
    // 1. Fetch the poll to validate optionIndex
    const { data: poll, error: pollError } = await supabase
      .from("polls")
      .select("options")
      .eq("id", pollId)
      .single();

    if (pollError || !poll) {
      console.error('submitVote poll fetch error:', pollError?.message);
      return { error: "Poll not found or an error occurred." };
    }

    // Validate optionIndex
    if (
      !Number.isInteger(optionIndex) ||
      optionIndex < 0 ||
      optionIndex >= poll.options.length
    ) {
      return { error: "Invalid option selected." };
    }

    // 2. Prevent duplicate votes for authenticated users
    if (user) {
      const { data: existingVote, error: voteError } = await supabase
        .from("votes")
        .select("id")
        .eq("poll_id", pollId)
        .eq("user_id", user.id)
        .single();

      if (voteError && voteError.code !== "PGRST116") {
        // PGRST116 means no rows found
        console.error('submitVote existing vote check error:', voteError.message);
        return { error: "Failed to check for existing vote." };
      }
      if (existingVote) {
        return { error: "You have already voted on this poll." };
      }
    }

    const { error } = await supabase.from("votes").insert([
      {
        poll_id: pollId,
        user_id: user?.id ?? null,
        option_index: optionIndex,
      },
    ]);

    if (error) {
      console.error('submitVote database insert error:', error.message);
      return { error: "Failed to submit vote. Please try again." };
    }
    revalidatePath(`/polls/${pollId}`); // Revalidate the specific poll page to show updated votes
    return { error: null };
  } catch (e) {
    console.error('submitVote exception:', e);
    return { error: "An unexpected error occurred while submitting your vote." };
  }
}

// DELETE POLL
export async function deletePoll(id: string) {
  const supabase = await createClient();
  const {
    data: { user },
    error: userError,
  } = await supabase.auth.getUser();

  if (userError) {
    console.error('deletePoll user fetch error:', userError.message);
    return { error: "Authentication failed. Please log in again." };
  }
  if (!user) {
    return { error: "You must be logged in to delete a poll." };
  }

  try {
    // Authorization check: Ensure the user owns the poll
    const { data: poll, error: fetchError } = await supabase
      .from("polls")
      .select("user_id")
      .eq("id", id)
      .single();

    if (fetchError || !poll) {
      console.error('deletePoll poll fetch error:', fetchError?.message);
      return { error: "Poll not found or an error occurred." };
    }

    if (poll.user_id !== user.id) {
      return { error: "You are not authorized to delete this poll." };
    }

    const { error } = await supabase.from("polls").delete().eq("id", id);
    if (error) {
      console.error('deletePoll database delete error:', error.message);
      return { error: "Failed to delete poll. Please try again." };
    }
    revalidatePath("/polls");
    return { error: null };
  } catch (e) {
    console.error('deletePoll exception:', e);
    return { error: "An unexpected error occurred while deleting the poll." };
  }
}

// UPDATE POLL
export async function updatePoll(pollId: string, formData: FormData) {
  const supabase = await createClient();

  const question = formData.get("question") as string;
  const options = formData.getAll("options").filter(Boolean) as string[];

  if (!question || options.length < 2) {
    return { error: "Please provide a question and at least two options." };
  }

  // Input length validation
  if (question.length > MAX_QUESTION_LENGTH) {
    return { error: `Question cannot exceed ${MAX_QUESTION_LENGTH} characters.` };
  }
  if (options.length > MAX_OPTIONS_COUNT) {
    return { error: `A poll cannot have more than ${MAX_OPTIONS_COUNT} options.` };
  }
  for (const option of options) {
    if (option.length > MAX_OPTION_LENGTH) {
      return { error: `Each option cannot exceed ${MAX_OPTION_LENGTH} characters.` };
    }
  }

  // Get user from session
  const {
    data: { user },
    error: userError,
  } = await supabase.auth.getUser();
  if (userError) {
    console.error('updatePoll user fetch error:', userError.message);
    return { error: "Authentication failed. Please log in again." };
  }
  if (!user) {
    return { error: "You must be logged in to update a poll." };
  }

  // Sanitize inputs to prevent XSS
  const sanitizedQuestion = filterXSS(question);
  const sanitizedOptions = options.map((option) => filterXSS(option));

  try {
    // Only allow updating polls owned by the user
    const { error } = await supabase
      .from("polls")
      .update({ question: sanitizedQuestion, options: sanitizedOptions })
      .eq("id", pollId)
      .eq("user_id", user.id);

    if (error) {
      console.error('updatePoll database update error:', error.message);
      return { error: "Failed to update poll. Please try again." };
    }
    revalidatePath(`/polls/${pollId}`); // Revalidate the specific poll page
    return { error: null };
  } catch (e) {
    console.error('updatePoll exception:', e);
    return { error: "An unexpected error occurred while updating the poll." };
  }
}
