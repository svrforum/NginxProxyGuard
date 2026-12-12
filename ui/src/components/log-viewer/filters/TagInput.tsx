import React, { useState, useRef, useEffect, useCallback } from 'react';
import { useTranslation } from 'react-i18next';
import type { TagInputProps } from '../types';
import { Button, Checkbox, IconX, Spinner, cx } from '../../ui';

export function TagInput({ id, values, onChange, placeholder, fetchSuggestions, className, helpText }: TagInputProps) {
  const { t } = useTranslation('logs');
  const [inputValue, setInputValue] = useState('');
  const [suggestions, setSuggestions] = useState<string[]>([]);
  const [showSuggestions, setShowSuggestions] = useState(false);
  const [loading, setLoading] = useState(false);
  const [selectedIndex, setSelectedIndex] = useState(-1);
  const [pendingSelections, setPendingSelections] = useState<string[]>([]);
  const inputRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLUListElement>(null);
  const containerRef = useRef<HTMLDivElement>(null);
  const debounceTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  // Debounced suggestion fetcher (300ms)
  const debouncedFetchSuggestions = useCallback(
    (query: string) => {
      if (debounceTimerRef.current) {
        clearTimeout(debounceTimerRef.current);
      }
      debounceTimerRef.current = setTimeout(async () => {
        if (!fetchSuggestions) return;
        setLoading(true);
        try {
          const results = await fetchSuggestions(query);
          setSuggestions((results || []).filter(s => !values.includes(s)));
          setShowSuggestions(true);
        } catch {
          setSuggestions([]);
        } finally {
          setLoading(false);
        }
      }, 300);
    },
    [fetchSuggestions, values]
  );

  // Cleanup debounce timer on unmount
  useEffect(() => {
    return () => {
      if (debounceTimerRef.current) {
        clearTimeout(debounceTimerRef.current);
      }
    };
  }, []);

  const addTag = (tag: string) => {
    const trimmed = tag.trim();
    if (trimmed && !values.includes(trimmed)) {
      onChange([...values, trimmed]);
    }
    setInputValue('');
    setSelectedIndex(-1);
  };

  const addMultipleTags = (tags: string[]) => {
    const newTags = tags.filter(t => t.trim() && !values.includes(t.trim()));
    if (newTags.length > 0) {
      onChange([...values, ...newTags]);
    }
    setPendingSelections([]);
    setInputValue('');
    setSuggestions([]);
    setShowSuggestions(false);
  };

  const removeTag = (index: number) => {
    onChange(values.filter((_, i) => i !== index));
  };

  const togglePendingSelection = (suggestion: string) => {
    setPendingSelections(prev => {
      if (prev.includes(suggestion)) {
        return prev.filter(s => s !== suggestion);
      } else {
        return [...prev, suggestion];
      }
    });
  };

  const handleInputChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const newValue = e.target.value;
    setInputValue(newValue);
    setSelectedIndex(-1);
    setPendingSelections([]);

    if (fetchSuggestions && newValue.length >= 1) {
      debouncedFetchSuggestions(newValue);
    } else {
      if (debounceTimerRef.current) {
        clearTimeout(debounceTimerRef.current);
      }
      setSuggestions([]);
      setShowSuggestions(false);
      setLoading(false);
    }
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (showSuggestions && suggestions.length > 0) {
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        setSelectedIndex(prev => {
          const next = prev < suggestions.length - 1 ? prev + 1 : 0;
          listRef.current?.children[next]?.scrollIntoView({ block: 'nearest' });
          return next;
        });
        return;
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        setSelectedIndex(prev => {
          const next = prev > 0 ? prev - 1 : suggestions.length - 1;
          listRef.current?.children[next]?.scrollIntoView({ block: 'nearest' });
          return next;
        });
        return;
      } else if (e.key === 'Enter' && selectedIndex >= 0) {
        e.preventDefault();
        togglePendingSelection(suggestions[selectedIndex]);
        return;
      } else if (e.key === 'Enter' && selectedIndex < 0 && pendingSelections.length === 0 && inputValue.trim()) {
        // No suggestion is highlighted — commit the typed value directly. This
        // is the only way to add a value that never matches an autocomplete
        // suggestion, e.g. a CIDR range like 192.168.1.0/24 in the IP exclude
        // filter (autocomplete only offers exact IPs seen in the logs). (#210)
        e.preventDefault();
        addTag(inputValue);
        setShowSuggestions(false);
        return;
      } else if (e.key === 'Escape') {
        if (pendingSelections.length > 0) {
          setPendingSelections([]);
        } else {
          setShowSuggestions(false);
        }
        setSelectedIndex(-1);
        return;
      }
    }

    if ((e.key === 'Enter' || e.key === ' ' || e.key === ',') && inputValue.trim() && (!showSuggestions || suggestions.length === 0)) {
      // Commit the typed value when the dropdown is closed OR has no matching
      // suggestions. Without the `suggestions.length === 0` case, a value that
      // matches nothing (e.g. a CIDR range like 192.168.1.0/24) could never be
      // added, because typing it still flips showSuggestions on. (#210)
      e.preventDefault();
      addTag(inputValue);
      setShowSuggestions(false);
    } else if (e.key === 'Enter' && pendingSelections.length > 0) {
      e.preventDefault();
      addMultipleTags(pendingSelections);
    } else if (e.key === 'Backspace' && !inputValue && values.length > 0) {
      removeTag(values.length - 1);
    }
  };

  const handleItemClick = (suggestion: string) => {
    togglePendingSelection(suggestion);
  };

  const handleApplySelection = () => {
    if (pendingSelections.length > 0) {
      addMultipleTags(pendingSelections);
    }
    inputRef.current?.focus();
  };

  useEffect(() => {
    const handleClickOutside = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        if (pendingSelections.length > 0) {
          addMultipleTags(pendingSelections);
        }
        setShowSuggestions(false);
        setSelectedIndex(-1);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    return () => document.removeEventListener('mousedown', handleClickOutside);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pendingSelections, values]);

  const helpId = id && helpText ? `${id}-help` : undefined;

  return (
    <div className="relative" ref={containerRef}>
      <div
        className={cx(
          'flex min-h-10 flex-wrap items-center gap-1 rounded-control border border-control bg-surface p-1.5',
          'transition-[border-color] duration-150 ease-out focus-within:border-accent',
          'focus-within:outline focus-within:outline-2 focus-within:outline-offset-1 focus-within:outline-accent',
          className,
        )}
        onClick={() => inputRef.current?.focus()}
      >
        {values.map((tag, index) => (
          <span
            key={index}
            className="inline-flex h-6 max-w-full items-center gap-0.5 rounded-badge bg-control ps-2 pe-0.5 text-caption font-medium text-fg"
          >
            <span className="truncate" title={tag}>{tag}</span>
            <button
              type="button"
              onClick={(e) => { e.stopPropagation(); removeTag(index); }}
              aria-label={`${t('filters.remove')}: ${tag}`}
              className="grid size-5 shrink-0 place-items-center rounded-badge text-fg-muted hover:bg-control-hover hover:text-fg"
            >
              <IconX size={12} />
            </button>
          </span>
        ))}
        <input
          ref={inputRef}
          id={id}
          type="text"
          value={inputValue}
          onChange={handleInputChange}
          onKeyDown={handleKeyDown}
          onFocus={() => suggestions.length > 0 && setShowSuggestions(true)}
          placeholder={values.length === 0 ? placeholder : ''}
          aria-describedby={helpId}
          aria-autocomplete={fetchSuggestions ? 'list' : undefined}
          aria-expanded={fetchSuggestions ? showSuggestions && suggestions.length > 0 : undefined}
          className="min-w-[100px] flex-1 border-none bg-transparent px-1.5 py-0.5 text-base text-fg outline-none placeholder:text-fg-subtle sm:text-[0.9375rem]"
        />
        {loading && (
          <span className="flex items-center pe-1 text-fg-subtle">
            <Spinner size={16} />
          </span>
        )}
      </div>
      {helpText && (
        <p id={helpId} className="mt-1 text-caption text-fg-subtle">{helpText}</p>
      )}
      {showSuggestions && suggestions.length > 0 && (
        <div className="surface absolute z-50 mt-1 w-full overflow-hidden rounded-control bg-raised shadow-raised">
          <ul ref={listRef} className="max-h-48 overflow-y-auto py-1">
            {suggestions.map((suggestion, index) => (
              <li
                key={index}
                onClick={() => handleItemClick(suggestion)}
                className={cx(
                  'flex cursor-pointer items-center gap-2 px-3 py-2 text-sm text-fg',
                  index === selectedIndex ? 'bg-accent-subtle' : 'hover:bg-hover',
                )}
              >
                <Checkbox
                  checked={pendingSelections.includes(suggestion)}
                  readOnly
                  tabIndex={-1}
                  aria-hidden="true"
                  className="pointer-events-none"
                />
                <span className="flex-1 truncate">{suggestion}</span>
              </li>
            ))}
          </ul>
          {pendingSelections.length > 0 && (
            <div className="flex items-center justify-between gap-2 border-t border-subtle px-3 py-2">
              <span className="text-caption text-fg-muted">
                {t('filters.nSelected', { count: pendingSelections.length })}
              </span>
              <Button size="sm" variant="primary" onClick={handleApplySelection}>
                {t('filters.addSelection')}
              </Button>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
