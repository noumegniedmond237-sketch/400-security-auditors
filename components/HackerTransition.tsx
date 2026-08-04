import React from 'react';

interface HackerTransitionProps {
  isVisible: boolean;
}

export const HackerTransition: React.FC<HackerTransitionProps> = ({ isVisible }) => {
  if (!isVisible) return null;

  return (
    <div 
      className="fixed inset-0 z-[100] pointer-events-none hacker-overlay"
      aria-hidden="true"
    />
  );
};
